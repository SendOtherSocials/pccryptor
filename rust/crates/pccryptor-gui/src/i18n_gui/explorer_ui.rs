//! Compile-time Top-8 localization tables for Secure RAM Explorer (`explorer_state.rs`,
//! `explorer_ops.rs`, `fluent_explorer.rs`, `explorer_window.rs`) (`BLK-15A`, `DEC-025`, `v2.3.0`).

use std::fmt::Write as _;

use pccryptor_core::{pick, ssd_wear_leveling_notice, Lang, VaultAuditSummary, ZipVaultSummary};

use super::errors_ui::{format_bytes, format_files_count, format_objects_count};
use super::L8;
use crate::explorer_state::{ExplorerAutoLockPreset, ExplorerBadge};
use crate::state::ThemeMode;

// ---------------------------------------------------------------------------
// Auto-lock presets & row badges
// ---------------------------------------------------------------------------

const T_AUTOLOCK_2M: L8 = [
    "Lock: 2 min",
    "Блокировка: 2 мин",
    "Sperre: 2 Min.",
    "Verrou : 2 min",
    "Bloqueo: 2 min",
    "Bloqueio: 2 min",
    "锁定：2 分钟",
    "ロック: 2分",
];
const T_AUTOLOCK_5M: L8 = [
    "Lock: 5 min",
    "Блокировка: 5 мин",
    "Sperre: 5 Min.",
    "Verrou : 5 min",
    "Bloqueo: 5 min",
    "Bloqueio: 5 min",
    "锁定：5 分钟",
    "ロック: 5分",
];
const T_AUTOLOCK_15M: L8 = [
    "Lock: 15 min",
    "Блокировка: 15 мин",
    "Sperre: 15 Min.",
    "Verrou : 15 min",
    "Bloqueo: 15 min",
    "Bloqueio: 15 min",
    "锁定：15 分钟",
    "ロック: 15分",
];
const T_AUTOLOCK_OFF: L8 = [
    "Lock: Off",
    "Блокировка: Выкл",
    "Sperre: Aus",
    "Verrou : Non",
    "Bloqueo: Off",
    "Bloqueio: Off",
    "锁定：关",
    "ロック: オフ",
];

#[must_use]
pub const fn autolock_preset_label(preset: ExplorerAutoLockPreset, lang: Lang) -> &'static str {
    let t = match preset {
        ExplorerAutoLockPreset::Min2 => T_AUTOLOCK_2M,
        ExplorerAutoLockPreset::Min5 => T_AUTOLOCK_5M,
        ExplorerAutoLockPreset::Min15 => T_AUTOLOCK_15M,
        ExplorerAutoLockPreset::Off => T_AUTOLOCK_OFF,
    };
    pick(lang, t)
}

const T_BADGE_FOLDER: L8 = [
    "Folder",
    "Папка",
    "Ordner",
    "Dossier",
    "Carpeta",
    "Pasta",
    "文件夹",
    "フォルダ",
];
const T_BADGE_PLAIN: L8 = [
    "Plain",
    "Открытый",
    "Klartext",
    "En clair",
    "Sin cifrar",
    "Em claro",
    "明文",
    "非暗号",
];

#[must_use]
pub const fn badge_label(badge: ExplorerBadge, lang: Lang) -> &'static str {
    match badge {
        ExplorerBadge::Folder => pick(lang, T_BADGE_FOLDER),
        ExplorerBadge::Tfs2 => "TFS2 ✓",
        ExplorerBadge::Tfs1 | ExplorerBadge::SosTfs1 => "TFS1 !",
        ExplorerBadge::Ssp1 => "SSP1 PQ",
        ExplorerBadge::Age => "AGE ✓",
        ExplorerBadge::Zip => "ZIP",
        ExplorerBadge::SevenZ => "7Z",
        ExplorerBadge::Tar => "TAR",
        ExplorerBadge::Rar => "RAR",
        ExplorerBadge::PlainFile => pick(lang, T_BADGE_PLAIN),
    }
}

// ---------------------------------------------------------------------------
// `explorer_state.rs` messages
// ---------------------------------------------------------------------------

const T_SYMLINK_NAV_DENIED: L8 = [
    "Navigating through a symbolic link or NTFS junction is forbidden.",
    "Переход по символической ссылке или точке соединения NTFS запрещён.",
    "Navigation über symbolische Links oder NTFS-Junctions ist verboten.",
    "La navigation via un lien symbolique ou une jonction NTFS est interdite.",
    "Está prohibido navegar por enlaces simbólicos o puntos de unión NTFS.",
    "A navegação por links simbólicos ou junções NTFS é proibida.",
    "禁止通过符号链接或 NTFS 联接点导航。",
    "シンボリックリンクや NTFS ジャンクション経由の移動は禁止されています。",
];
const T_DIR_NOT_FOUND: L8 = [
    "The specified folder was not found on disk.",
    "Указанная папка не найдена на диске.",
    "Der angegebene Ordner wurde auf dem Datenträger nicht gefunden.",
    "Le dossier spécifié est introuvable sur le disque.",
    "No se encontró la carpeta especificada en el disco.",
    "A pasta especificada não foi encontrada no disco.",
    "磁盘上未找到指定的文件夹。",
    "指定されたフォルダがディスク上に見つかりません。",
];
const T_NESTED_ARCH_CLOSED: L8 = [
    "Nested archive closed and wiped in RAM (0 residue bytes).",
    "Вложенный архив закрыт и очищен в RAM (0 байт остатка).",
    "Verschachteltes Archiv geschlossen und im RAM gelöscht (0 Rest-Bytes).",
    "Archive imbriquée fermée et effacée en RAM (0 octet résiduel).",
    "Archivo comprimido anidado cerrado y borrado en RAM (0 bytes residuales).",
    "Arquivo compactado aninhado fechado e limpo na RAM (0 bytes residuais).",
    "嵌套压缩包已关闭并在内存中擦除（0 字节残留）。",
    "ネストされたアーカイブを閉じて RAM を消去しました（残留 0 バイト）。",
];
const T_ARCH_CLOSED: L8 = [
    "Archive closed and completely wiped in RAM (0 bytes on disk).",
    "Архив закрыт и полностью очищен в RAM (0 байт на диске).",
    "Archiv geschlossen und vollständig im RAM gelöscht (0 Bytes auf Datenträger).",
    "Archive fermée et entièrement effacée en RAM (0 octet sur disque).",
    "Archivo comprimido cerrado y borrado por completo en RAM (0 bytes en disco).",
    "Arquivo compactado fechado e totalmente limpo na RAM (0 bytes no disco).",
    "压缩包已关闭并在内存中彻底擦除（磁盘 0 字节）。",
    "アーカイブを閉じて RAM から完全に消去しました（ディスク書き込み 0 バイト）。",
];
const T_SYMLINKS_FORBIDDEN: L8 = [
    "Symbolic links and NTFS junctions are forbidden.",
    "Символические ссылки и точки соединения NTFS запрещены.",
    "Symbolische Links und NTFS-Junctions sind verboten.",
    "Les liens symboliques et jonctions NTFS sont interdits.",
    "Los enlaces simbólicos y puntos de unión NTFS están prohibidos.",
    "Links simbólicos e junções NTFS são proibidos.",
    "禁止使用符号链接和 NTFS 联接点。",
    "シンボリックリンクおよび NTFS ジャンクションは禁止されています。",
];
const T_UNKNOWN_CONTAINER: L8 = [
    "Unknown container format.",
    "Неизвестный формат контейнера.",
    "Unbekanntes Containerformat.",
    "Format de conteneur inconnu.",
    "Formato de contenedor desconocido.",
    "Formato de contêiner desconhecido.",
    "未知的容器格式。",
    "不明なコンテナ形式です。",
];
const T_UNSUPPORTED_ARCHIVE: L8 = [
    "The file is not a supported archive.",
    "Файл не является поддерживаемым архивом.",
    "Die Datei ist kein unterstütztes Archiv.",
    "Le fichier n'est pas une archive prise en charge.",
    "El archivo no es un archivo comprimido compatible.",
    "O arquivo não é um arquivo compactado compatível.",
    "该文件不是受支持的压缩包格式。",
    "このファイルは対応しているアーカイブ形式ではありません。",
];
const T_PROMPT_PLAIN_ARCH_PW: L8 = [
    "This archive is password-protected (e.g. encrypted .7z headers). Enter password:",
    "Архив защищён паролем (например, зашифрованные заголовки .7z). Введите пароль:",
    "Archiv ist passwortgeschützt (z. B. verschlüsselte .7z-Header). Passwort eingeben:",
    "Archive protégée par mot de passe (ex. en-têtes .7z chiffrés). Saisissez le mot de passe :",
    "Este archivo comprimido está protegido con contraseña (p. ej. cabeceras .7z cifradas). Introduzca la contraseña:",
    "Este arquivo compactado está protegido por senha (ex.: cabeçalhos .7z criptografados). Digite a senha:",
    "该压缩包受密码保护（例如加密的 .7z 文件头）。请输入密码：",
    "このアーカイブはパスワード保護されています（例: 暗号化 .7z ヘッダー）。パスワードを入力してください:",
];
const T_ERR_OPEN_ARCHIVE: L8 = [
    "Failed to open archive in RAM.",
    "Не удалось открыть архив в RAM.",
    "Archiv konnte nicht im RAM geöffnet werden.",
    "Impossible d'ouvrir l'archive en RAM.",
    "No se pudo abrir el archivo comprimido en RAM.",
    "Não foi possível abrir o arquivo compactado na RAM.",
    "无法在内存中打开压缩包。",
    "RAM 内でアーカイブを開けませんでした。",
];
const T_PROMPT_ENC_ARCH_PW: L8 = [
    "Enter password to open the encrypted archive in RAM:",
    "Введите пароль для открытия зашифрованного архива в RAM:",
    "Passwort zum Öffnen des verschlüsselten Archivs im RAM eingeben:",
    "Saisissez le mot de passe pour ouvrir l'archive chiffrée en RAM :",
    "Introduzca la contraseña para abrir el archivo comprimido cifrado en RAM:",
    "Digite a senha para abrir o arquivo compactado criptografado na RAM:",
    "请输入密码以在内存中打开加密压缩包：",
    "暗号化アーカイブを RAM で開くためのパスワードを入力してください:",
];
const T_PROMPT_INNER_ARCH_PW: L8 = [
    "The inner archive is protected with a separate password. Enter archive password:",
    "Внутренний архив защищён отдельным паролем. Введите пароль архива:",
    "Das innere Archiv ist separat passwortgeschützt. Archivpasswort eingeben:",
    "L'archive interne est protégée par un mot de passe distinct. Saisissez-le :",
    "El archivo comprimido interno tiene una contraseña aparte. Introduzca la contraseña:",
    "O arquivo compactado interno é protegido por outra senha. Digite a senha:",
    "内部压缩包设有独立密码，请输入压缩包密码：",
    "内部アーカイブは別のパスワードで保護されています。パスワードを入力してください:",
];
const T_PROMPT_SESSION_PW_MISMATCH_ARCH: L8 = [
    "Session password did not match this archive. Enter another password:",
    "Пароль сессии не подошёл для этого архива. Введите другой пароль:",
    "Das Sitzungspasswort passt nicht zu diesem Archiv. Anderes Passwort eingeben:",
    "Le mot de passe de session ne correspond pas à cette archive. Saisissez-en un autre :",
    "La contraseña de sesión no coincide con este archivo comprimido. Introduzca otra contraseña:",
    "A senha da sessão não corresponde a este arquivo compactado. Digite outra senha:",
    "会话密码与此压缩包不匹配，请输入其他密码：",
    "セッションパスワードがこのアーカイブに一致しません。別のパスワードを入力してください:",
];
const T_ERR_OPEN_ENC_ARCHIVE: L8 = [
    "Failed to open encrypted archive in RAM.",
    "Не удалось открыть зашифрованный архив в RAM.",
    "Verschlüsseltes Archiv konnte nicht im RAM geöffnet werden.",
    "Impossible d'ouvrir l'archive chiffrée en RAM.",
    "No se pudo abrir el archivo comprimido cifrado en RAM.",
    "Não foi possível abrir o arquivo compactado criptografado na RAM.",
    "无法在内存中打开加密压缩包。",
    "RAM 内で暗号化アーカイブを開けませんでした。",
];
const T_NEED_SSP_COMPANION: L8 = [
    "To open .ssp, unlock the .ssbk key vault in the SendOtherSocials Companion window.",
    "Для открытия .ssp разблокируйте хранилище ключей .ssbk в окне «Компаньон SOS».",
    "Zum Öffnen von .ssp entsperren Sie den .ssbk-Tresor im Fenster „SendOtherSocials-Begleiter“.",
    "Pour ouvrir .ssp, déverrouillez le coffre .ssbk dans la fenêtre Compagnon SendOtherSocials.",
    "Para abrir .ssp, desbloquee la bóveda .ssbk en la ventana Asistente SendOtherSocials.",
    "Para abrir .ssp, desbloqueie o cofre .ssbk na janela Parceiro SendOtherSocials.",
    "要打开 .ssp 文件，请在“SendOtherSocials 电脑助手”窗口中解锁 .ssbk 密钥库。",
    ".ssp を開くには SendOtherSocials PC連携ウィンドウで .ssbk キーストアを復号してください。",
];
const T_PROMPT_INNER_SSP_ARCH_PW: L8 = [
    "The archive inside .ssp is password-protected. Enter password:",
    "Внутренний архив внутри .ssp защищён паролем. Введите пароль:",
    "Das Archiv in .ssp ist passwortgeschützt. Passwort eingeben:",
    "L'archive contenue dans .ssp est protégée par mot de passe. Saisissez-le :",
    "El archivo comprimido dentro de .ssp está protegido con contraseña. Introduzca la contraseña:",
    "O arquivo compactado dentro de .ssp está protegido por senha. Digite a senha:",
    ".ssp 内的压缩包受密码保护，请输入密码：",
    ".ssp 内のアーカイブはパスワード保護されています。パスワードを入力してください:",
];
const T_ERR_NO_OPEN_ARCHIVE: L8 = [
    "No archive is currently open.",
    "Нет открытого архива.",
    "Kein Archiv geöffnet.",
    "Aucune archive ouverte.",
    "No hay ningún archivo comprimido abierto.",
    "Nenhum arquivo compactado aberto.",
    "当前没有打开的压缩包。",
    "開いているアーカイブがありません。",
];
const T_ERR_ARCHIVE_NOT_OPEN: L8 = [
    "Archive is not open.",
    "Архив не открыт.",
    "Archiv ist nicht geöffnet.",
    "L'archive n'est pas ouverte.",
    "El archivo comprimido no está abierto.",
    "O arquivo compactado não está aberto.",
    "压缩包未打开。",
    "アーカイブが開いていません。",
];
const T_PROMPT_NESTED_ARCH_PW: L8 = [
    "A password is required to open the nested archive:",
    "Для открытия вложенного архива требуется пароль:",
    "Zum Öffnen des verschachtelten Archivs ist ein Passwort erforderlich:",
    "Un mot de passe est requis pour ouvrir l'archive imbriquée :",
    "Se requiere una contraseña para abrir el archivo comprimido anidado:",
    "É necessária uma senha para abrir o arquivo compactado aninhado:",
    "打开嵌套压缩包需要输入密码：",
    "ネストされたアーカイブを開くにはパスワードが必要です:",
];
const T_ERR_NESTED_CONTAINER_AUTH: L8 = [
    "Wrong password or corrupted nested container data (authentication failed).",
    "Неверный пароль или повреждённые данные вложенного контейнера (проверка подлинности не пройдена).",
    "Falsches Passwort oder beschädigte Daten im verschachtelten Container (Authentifizierung fehlgeschlagen).",
    "Mot de passe incorrect ou données du conteneur imbriqué corrompues (échec d'authentification).",
    "Contraseña incorrecta o datos del contenedor anidado dañados (falló la autenticación).",
    "Senha incorreta ou dados do contêiner aninhado corrompidos (falha na autenticação).",
    "密码错误或嵌套加密容器数据已损坏（身份认证失败）。",
    "パスワードが誤っているか、ネストされたコンテナのデータが破損しています（認証失敗）。",
];
const T_PROMPT_SESSION_PW_NESTED_ARCH: L8 = [
    "Session password did not match the nested archive. Enter password:",
    "Пароль сессии не подошёл для вложенного архива. Введите пароль:",
    "Sitzungspasswort passt nicht zum verschachtelten Archiv. Passwort eingeben:",
    "Le mot de passe de session ne correspond pas à l'archive imbriquée. Saisissez-le :",
    "La contraseña de sesión no coincide con el archivo comprimido anidado. Introduzca la contraseña:",
    "A senha da sessão não corresponde ao arquivo compactado aninhado. Digite a senha:",
    "会话密码与嵌套压缩包不匹配，请输入密码：",
    "セッションパスワードがネストされたアーカイブに一致しません。パスワードを入力してください:",
];
const T_NEED_NESTED_SSP_COMPANION: L8 = [
    "To open the nested .ssp container, unlock the .ssbk vault in Companion (or no matching key is loaded).",
    "Для открытия вложенного .ssp разблокируйте хранилище ключей .ssbk в окне «Компаньон SOS» (или отсутствует подходящий ключ).",
    "Zum Öffnen der verschachtelten .ssp-Datei entsperren Sie den .ssbk-Tresor im Begleiter (oder kein passender Schlüssel).",
    "Pour ouvrir le .ssp imbriqué, déverrouillez le coffre .ssbk dans Compagnon (ou aucune clé correspondante).",
    "Para abrir el .ssp anidado, desbloquee la bóveda .ssbk en Asistente (o falta una clave compatible).",
    "Para abrir o .ssp aninhado, desbloqueie o cofre .ssbk no Parceiro (ou nenhuma chave compatível).",
    "要打开嵌套的 .ssp 容器，请在电脑助手中解锁 .ssbk 密钥库（或缺少匹配密钥）。",
    "ネストされた .ssp を開くには PC連携で .ssbk キーストアを復号してください（または一致する鍵がありません）。",
];
const T_ERR_ENTRY_NOT_FOUND: L8 = [
    "File not found in archive.",
    "Файл не найден в архиве.",
    "Datei im Archiv nicht gefunden.",
    "Fichier introuvable dans l'archive.",
    "Archivo no encontrado en el archivo comprimido.",
    "Arquivo não encontrado no arquivo compactado.",
    "压缩包中未找到该文件。",
    "アーカイブ内にファイルが見つかりません。",
];
const T_PROMPT_ENTRY_PW: L8 = [
    "This file inside the archive is password-protected. Enter password:",
    "Этот файл внутри архива защищён паролем. Введите пароль:",
    "Diese Datei im Archiv ist passwortgeschützt. Passwort eingeben:",
    "Ce fichier dans l'archive est protégé par mot de passe. Saisissez-le :",
    "Este archivo dentro del contenedor está protegido con contraseña. Introduzca la contraseña:",
    "Este arquivo dentro do contêiner está protegido por senha. Digite a senha:",
    "压缩包内的此文件受密码保护，请输入密码：",
    "アーカイブ内のこのファイルはパスワード保護されています。パスワードを入力してください:",
];
const T_ERR_WRONG_ENTRY_PW: L8 = [
    "Wrong password for the encrypted file inside the archive.",
    "Неверный пароль для зашифрованного файла внутри архива.",
    "Falsches Passwort für die verschlüsselte Datei im Archiv.",
    "Mot de passe incorrect pour le fichier chiffré dans l'archive.",
    "Contraseña incorrecta para el archivo cifrado dentro del contenedor.",
    "Senha incorreta para o arquivo criptografado dentro do contêiner.",
    "压缩包内加密文件的密码错误。",
    "アーカイブ内の暗号化ファイルのパスワードが間違っています。",
];
const T_PROMPT_RETRY_ENTRY_PW: L8 = [
    "Wrong password for this archive entry. Enter the correct password:",
    "Неверный пароль для файла внутри архива. Введите правильный пароль:",
    "Falsches Passwort für die Archivdatei. Richtiges Passwort eingeben:",
    "Mot de passe incorrect pour ce fichier de l'archive. Saisissez le bon mot de passe :",
    "Contraseña incorrecta para el archivo interno. Introduzca la contraseña correcta:",
    "Senha incorreta para o arquivo interno. Digite a senha correta:",
    "压缩包内文件密码错误，请输入正确的密码：",
    "アーカイブ内ファイルのパスワードが誤っています。正しいパスワードを入力してください:",
];
const T_ERR_READ_ARCHIVE_ENTRY: L8 = [
    "Failed to read file from archive.",
    "Не удалось прочитать файл из архива.",
    "Datei konnte nicht aus dem Archiv gelesen werden.",
    "Impossible de lire le fichier depuis l'archive.",
    "No se pudo leer el archivo del contenedor.",
    "Não foi possível ler o arquivo do contêiner.",
    "无法从压缩包读取文件。",
    "アーカイブからファイルを読み込めませんでした。",
];
const T_ERR_IS_NESTED_ARCH_OPEN_IN_EXPLORER: L8 = [
    "This item is a nested archive — open it in the Explorer window.",
    "Этот элемент является вложенным архивом — откройте его в окне Проводника.",
    "Dieses Element ist ein verschachteltes Archiv — öffnen Sie es im Explorer-Fenster.",
    "Cet élément est une archive imbriquée — ouvrez-le dans l'Explorateur.",
    "Este elemento es un archivo comprimido anidado — ábralo desde la ventana del Explorador.",
    "Este item é um arquivo compactado aninhado — abra-o na janela do Explorador.",
    "此项目是嵌套压缩包 — 请在资源管理器窗口中打开。",
    "この項目はネストされたアーカイブです — エクスプローラーウィンドウで開いてください。",
];
const T_PROMPT_INNER_ARCH_PW_SHORT: L8 = [
    "Inner archive is password-protected. Enter archive password:",
    "Внутренний архив защищён паролем. Введите пароль архива:",
    "Inneres Archiv ist passwortgeschützt. Archivpasswort eingeben:",
    "Archive interne protégée par mot de passe. Saisissez le mot de passe :",
    "El archivo comprimido interno está protegido con contraseña. Introduzca la contraseña:",
    "O arquivo compactado interno é protegido por senha. Digite a senha:",
    "内部压缩包受密码保护，请输入密码：",
    "内部アーカイブはパスワード保護されています。パスワードを入力してください:",
];
const T_ERR_WRONG_NESTED_ARCH_PW: L8 = [
    "Wrong password for nested archive.",
    "Неверный пароль для вложенного архива.",
    "Falsches Passwort für das verschachtelte Archiv.",
    "Mot de passe incorrect pour l'archive imbriquée.",
    "Contraseña incorrecta para el archivo comprimido anidado.",
    "Senha incorreta para o arquivo compactado aninhado.",
    "嵌套压缩包密码错误。",
    "ネストされたアーカイブのパスワードが間違っています。",
];
const T_ERR_OPEN_DIR_SYMLINK: L8 = [
    "Failed to open folder: path contains a symlink/junction or access was denied.",
    "Не удалось открыть папку: путь содержит символическую ссылку, точку соединения или доступ запрещён.",
    "Ordner konnte nicht geöffnet werden: Symlink/Junction erkannt oder Zugriff verweigert.",
    "Impossible d'ouvrir le dossier : lien symbolique/jonction détecté ou accès refusé.",
    "No se pudo abrir la carpeta: enlace simbólico/unión detectado o acceso denegado.",
    "Não foi possível abrir a pasta: link simbólico/junção detectado ou acesso negado.",
    "无法打开文件夹：路径包含符号链接/联接点或访问被拒绝。",
    "フォルダを開けません: シンボリックリンク/ジャンクションまたはアクセス拒否です。",
];
const T_ERR_READ_DISK_DIR: L8 = [
    "Failed to read contents of the selected disk folder.",
    "Не удалось прочитать содержимое выбранной папки на диске.",
    "Inhalt des gewählten Ordners konnte nicht gelesen werden.",
    "Impossible de lire le contenu du dossier sélectionné sur le disque.",
    "No se pudo leer el contenido de la carpeta seleccionada en el disco.",
    "Não foi possível ler o conteúdo da pasta selecionada no disco.",
    "无法读取所选磁盘文件夹的内容。",
    "選択したディスクフォルダの内容を読み込めませんでした。",
];
const T_PROMPT_STREAM_MEDIA_PW: L8 = [
    "A password is required to stream this encrypted media file:",
    "Для потокового воспроизведения зашифрованного медиафайла требуется пароль:",
    "Für das Streaming dieser verschlüsselten Mediendatei ist ein Passwort erforderlich:",
    "Un mot de passe est requis pour lire en continu ce média chiffré :",
    "Se requiere una contraseña para reproducir en streaming este archivo multimedia cifrado:",
    "É necessária uma senha para reproduzir por streaming esta mídia criptografada:",
    "流式播放此加密媒体文件需要输入密码：",
    "暗号化メディアをストリーミング再生するにはパスワードが必要です:",
];
const T_ERR_STREAM_TFS1_MEDIA: L8 = [
    "Wrong password or corrupted TFS1 media container (audio/video header unrecognized).",
    "Неверный пароль или повреждённый медиаконтейнер TFS1 (заголовок аудио/видео не распознан).",
    "Falsches Passwort oder beschädigter TFS1-Mediacontainer (Audio-/Video-Header ungültig).",
    "Mot de passe incorrect ou conteneur média TFS1 corrompu (en-tête audio/vidéo non reconnu).",
    "Contraseña incorrecta o contenedor multimedia TFS1 dañado (cabecera no reconocida).",
    "Senha incorreta ou contêiner de mídia TFS1 corrompido (cabeçalho não reconhecido).",
    "密码错误或 TFS1 媒体容器已损坏（无法识别音视频头）。",
    "パスワード誤りまたは TFS1 メディアコンテナ破損（音声/映像ヘッダー認識不可）。",
];
const T_ERR_STREAM_TFS2_MEDIA: L8 = [
    "Wrong password or corrupted nested TFS2 media container (authentication failed).",
    "Неверный пароль или повреждённые данные вложенного медиаконтейнера TFS2 (проверка подлинности не пройдена).",
    "Falsches Passwort oder beschädigter verschachtelter TFS2-Mediacontainer (Authentifizierung fehlgeschlagen).",
    "Mot de passe incorrect ou conteneur média TFS2 imbriqué corrompu (échec d'authentification).",
    "Contraseña incorrecta o contenedor multimedia TFS2 anidado dañado (falló la autenticación).",
    "Senha incorreta ou contêiner de mídia TFS2 aninhado corrompido (falha na autenticação).",
    "密码错误或嵌套 TFS2 媒体容器数据损坏（身份认证失败）。",
    "パスワード誤りまたはネスト TFS2 メディアコンテナ破損（認証失敗）。",
];
const T_PROMPT_SESSION_PW_NESTED_MEDIA: L8 = [
    "Session password did not match the nested media file. Enter password:",
    "Пароль сессии не подошёл для вложенного медиафайла. Введите пароль:",
    "Sitzungspasswort passt nicht zur verschachtelten Mediendatei. Passwort eingeben:",
    "Le mot de passe de session ne correspond pas au média imbriqué. Saisissez-le :",
    "La contraseña de sesión no coincide con el archivo multimedia anidado. Introduzca la contraseña:",
    "A senha da sessão não corresponde à mídia aninhada. Digite a senha:",
    "会话密码与嵌套媒体文件不匹配，请输入密码：",
    "セッションパスワードがネストされたメディアに一致しません。パスワードを入力してください:",
];
const T_ERR_OPEN_STREAM_MEDIA: L8 = [
    "Failed to open streaming media container in RAM.",
    "Не удалось открыть потоковый медиаконтейнер в RAM.",
    "Streaming-Mediacontainer konnte nicht im RAM geöffnet werden.",
    "Impossible d'ouvrir le conteneur média en streaming en RAM.",
    "No se pudo abrir el contenedor multimedia en streaming en RAM.",
    "Não foi possível abrir o contêiner de mídia em streaming na RAM.",
    "无法在内存中打开流式媒体容器。",
    "RAM 内でストリーミングメディアコンテナを開けませんでした。",
];
const T_ERR_CANCELLED_BY_USER: L8 = [
    "Operation cancelled by user.",
    "Операция отменена пользователем.",
    "Vorgang vom Benutzer abgebrochen.",
    "Opération annulée par l'utilisateur.",
    "Operación cancelada por el usuario.",
    "Operação cancelada pelo usuário.",
    "用户已取消操作。",
    "ユーザーによって操作がキャンセルされました。",
];
const T_PROMPT_EXTRACT_ENTRY_PW: L8 = [
    "This file inside the archive is password-protected. Open it with its password first.",
    "Этот файл внутри архива защищён паролем. Сначала откройте его с паролем.",
    "Diese Datei im Archiv ist passwortgeschützt. Öffnen Sie sie zuerst mit dem Passwort.",
    "Ce fichier dans l'archive est protégé par mot de passe. Ouvrez-le d'abord avec son mot de passe.",
    "Este archivo dentro del contenedor está protegido con contraseña. Ábralo primero con contraseña.",
    "Este arquivo no contêiner está protegido por senha. Abra-o primeiro com a senha.",
    "压缩包内的此文件受密码保护，请先使用密码打开它。",
    "アーカイブ内のこのファイルはパスワード保護されています。先にパスワードで開いてください。",
];
const T_ERR_WRONG_EXTRACT_PW: L8 = [
    "Wrong password for extracting the file from the archive.",
    "Неверный пароль для извлечения файла из архива.",
    "Falsches Passwort zum Entpacken der Datei aus dem Archiv.",
    "Mot de passe incorrect pour extraire le fichier de l'archive.",
    "Contraseña incorrecta para extraer el archivo del contenedor.",
    "Senha incorreta para extrair o arquivo do contêiner.",
    "从压缩包提取文件的密码错误。",
    "アーカイブからファイルを抽出するパスワードが間違っています。",
];
const T_ERR_EXTRACT_ENTRY: L8 = [
    "Failed to extract file from archive.",
    "Не удалось извлечь файл из архива.",
    "Datei konnte nicht aus dem Archiv entpackt werden.",
    "Impossible d'extraire le fichier de l'archive.",
    "No se pudo extraer el archivo del contenedor.",
    "Não foi possível extrair o arquivo do contêiner.",
    "无法从压缩包提取文件。",
    "アーカイブからファイルを抽出できませんでした。",
];
const T_NEED_NESTED_SSP_SHORT: L8 = [
    "To open the nested .ssp container, unlock the .ssbk key vault in Companion.",
    "Для открытия вложенного .ssp разблокируйте хранилище ключей .ssbk в окне «Компаньон SOS».",
    "Zum Öffnen der verschachtelten .ssp-Datei entsperren Sie den .ssbk-Tresor im Begleiter.",
    "Pour ouvrir le .ssp imbriqué, déverrouillez le coffre .ssbk dans Compagnon.",
    "Para abrir el .ssp anidado, desbloquee la bóveda .ssbk en Asistente.",
    "Para abrir o .ssp aninhado, desbloqueie o cofre .ssbk no Parceiro.",
    "要打开嵌套的 .ssp，请在“SendOtherSocials 电脑助手”中解锁 .ssbk 密钥库。",
    "ネストされた .ssp を開くには PC連携ウィンドウで .ssbk キーストアを復号してください。",
];
const T_PROMPT_NESTED_FILE_PW: L8 = [
    "A password is required to open the nested encrypted file:",
    "Для открытия вложенного зашифрованного файла требуется пароль:",
    "Zum Öffnen der verschachtelten verschlüsselten Datei ist ein Passwort erforderlich:",
    "Un mot de passe est requis pour ouvrir le fichier chiffré imbriqué :",
    "Se requiere una contraseña para abrir el archivo cifrado anidado:",
    "É necessária uma senha para abrir o arquivo criptografado aninhado:",
    "打开嵌套加密文件需要输入密码：",
    "ネストされた暗号化ファイルを開くにはパスワードが必要です:",
];
const T_PROMPT_SESSION_PW_NESTED_FILE: L8 = [
    "Session password did not match the nested file. Enter password:",
    "Пароль сессии не подошёл для вложенного файла. Введите пароль:",
    "Sitzungspasswort passt nicht zur verschachtelten Datei. Passwort eingeben:",
    "Le mot de passe de session ne correspond pas au fichier imbriqué. Saisissez-le :",
    "La contraseña de sesión no coincide con el archivo anidado. Introduzca la contraseña:",
    "A senha da sessão não corresponde ao arquivo aninhado. Digite a senha:",
    "会话密码与嵌套文件不匹配，请输入密码：",
    "セッションパスワードがネストされたファイルに一致しません。パスワードを入力してください:",
];
const T_ERR_DECRYPT_NESTED: L8 = [
    "Failed to decrypt nested container in RAM.",
    "Не удалось расшифровать вложенный контейнер в RAM.",
    "Verschachtelter Container konnte nicht im RAM entschlüsselt werden.",
    "Impossible de déchiffrer le conteneur imbriqué en RAM.",
    "No se pudo descifrar el contenedor anidado en RAM.",
    "Não foi possível descriptografar o contêiner aninhado na RAM.",
    "无法在内存中解密嵌套容器。",
    "RAM 内でネストされたコンテナを復号できませんでした。",
];

#[must_use]
pub const fn symlink_nav_denied(lang: Lang) -> &'static str {
    pick(lang, T_SYMLINK_NAV_DENIED)
}
#[must_use]
pub const fn dir_not_found(lang: Lang) -> &'static str {
    pick(lang, T_DIR_NOT_FOUND)
}
#[must_use]
pub const fn nested_arch_closed(lang: Lang) -> &'static str {
    pick(lang, T_NESTED_ARCH_CLOSED)
}
#[must_use]
pub const fn arch_closed(lang: Lang) -> &'static str {
    pick(lang, T_ARCH_CLOSED)
}
#[must_use]
pub const fn symlinks_forbidden(lang: Lang) -> &'static str {
    pick(lang, T_SYMLINKS_FORBIDDEN)
}
#[must_use]
pub const fn unknown_container(lang: Lang) -> &'static str {
    pick(lang, T_UNKNOWN_CONTAINER)
}
#[must_use]
pub const fn unsupported_archive(lang: Lang) -> &'static str {
    pick(lang, T_UNSUPPORTED_ARCHIVE)
}
#[must_use]
pub const fn prompt_plain_arch_pw(lang: Lang) -> &'static str {
    pick(lang, T_PROMPT_PLAIN_ARCH_PW)
}
#[must_use]
pub const fn err_open_archive(lang: Lang) -> &'static str {
    pick(lang, T_ERR_OPEN_ARCHIVE)
}
#[must_use]
pub const fn prompt_enc_arch_pw(lang: Lang) -> &'static str {
    pick(lang, T_PROMPT_ENC_ARCH_PW)
}
#[must_use]
pub const fn prompt_inner_arch_pw(lang: Lang) -> &'static str {
    pick(lang, T_PROMPT_INNER_ARCH_PW)
}
#[must_use]
pub const fn prompt_session_pw_mismatch_arch(lang: Lang) -> &'static str {
    pick(lang, T_PROMPT_SESSION_PW_MISMATCH_ARCH)
}
#[must_use]
pub const fn err_open_enc_archive(lang: Lang) -> &'static str {
    pick(lang, T_ERR_OPEN_ENC_ARCHIVE)
}
#[must_use]
pub const fn need_ssp_companion(lang: Lang) -> &'static str {
    pick(lang, T_NEED_SSP_COMPANION)
}
#[must_use]
pub const fn prompt_inner_ssp_arch_pw(lang: Lang) -> &'static str {
    pick(lang, T_PROMPT_INNER_SSP_ARCH_PW)
}
#[must_use]
pub const fn err_no_open_archive(lang: Lang) -> &'static str {
    pick(lang, T_ERR_NO_OPEN_ARCHIVE)
}
#[must_use]
pub const fn err_archive_not_open(lang: Lang) -> &'static str {
    pick(lang, T_ERR_ARCHIVE_NOT_OPEN)
}
#[must_use]
pub const fn prompt_nested_arch_pw(lang: Lang) -> &'static str {
    pick(lang, T_PROMPT_NESTED_ARCH_PW)
}
#[must_use]
pub const fn err_nested_container_auth(lang: Lang) -> &'static str {
    pick(lang, T_ERR_NESTED_CONTAINER_AUTH)
}
#[must_use]
pub const fn prompt_session_pw_nested_arch(lang: Lang) -> &'static str {
    pick(lang, T_PROMPT_SESSION_PW_NESTED_ARCH)
}
#[must_use]
pub const fn need_nested_ssp_companion(lang: Lang) -> &'static str {
    pick(lang, T_NEED_NESTED_SSP_COMPANION)
}
#[must_use]
pub const fn err_entry_not_found(lang: Lang) -> &'static str {
    pick(lang, T_ERR_ENTRY_NOT_FOUND)
}
#[must_use]
pub const fn prompt_entry_pw(lang: Lang) -> &'static str {
    pick(lang, T_PROMPT_ENTRY_PW)
}
#[must_use]
pub const fn err_wrong_entry_pw(lang: Lang) -> &'static str {
    pick(lang, T_ERR_WRONG_ENTRY_PW)
}
#[must_use]
pub const fn prompt_retry_entry_pw(lang: Lang) -> &'static str {
    pick(lang, T_PROMPT_RETRY_ENTRY_PW)
}
#[must_use]
pub const fn err_read_archive_entry(lang: Lang) -> &'static str {
    pick(lang, T_ERR_READ_ARCHIVE_ENTRY)
}
#[must_use]
pub const fn err_is_nested_arch_open_in_explorer(lang: Lang) -> &'static str {
    pick(lang, T_ERR_IS_NESTED_ARCH_OPEN_IN_EXPLORER)
}
#[must_use]
pub const fn prompt_inner_arch_pw_short(lang: Lang) -> &'static str {
    pick(lang, T_PROMPT_INNER_ARCH_PW_SHORT)
}
#[must_use]
pub const fn err_wrong_nested_arch_pw(lang: Lang) -> &'static str {
    pick(lang, T_ERR_WRONG_NESTED_ARCH_PW)
}
#[must_use]
pub const fn err_open_dir_symlink(lang: Lang) -> &'static str {
    pick(lang, T_ERR_OPEN_DIR_SYMLINK)
}
#[must_use]
pub const fn err_read_disk_dir(lang: Lang) -> &'static str {
    pick(lang, T_ERR_READ_DISK_DIR)
}
#[must_use]
pub const fn prompt_stream_media_pw(lang: Lang) -> &'static str {
    pick(lang, T_PROMPT_STREAM_MEDIA_PW)
}
#[must_use]
pub const fn err_stream_tfs1_media(lang: Lang) -> &'static str {
    pick(lang, T_ERR_STREAM_TFS1_MEDIA)
}
#[must_use]
pub const fn err_stream_tfs2_media(lang: Lang) -> &'static str {
    pick(lang, T_ERR_STREAM_TFS2_MEDIA)
}
#[must_use]
pub const fn prompt_session_pw_nested_media(lang: Lang) -> &'static str {
    pick(lang, T_PROMPT_SESSION_PW_NESTED_MEDIA)
}
#[must_use]
pub const fn err_open_stream_media(lang: Lang) -> &'static str {
    pick(lang, T_ERR_OPEN_STREAM_MEDIA)
}
#[must_use]
pub const fn err_cancelled_by_user(lang: Lang) -> &'static str {
    pick(lang, T_ERR_CANCELLED_BY_USER)
}
#[must_use]
pub const fn prompt_extract_entry_pw(lang: Lang) -> &'static str {
    pick(lang, T_PROMPT_EXTRACT_ENTRY_PW)
}
#[must_use]
pub const fn err_wrong_extract_pw(lang: Lang) -> &'static str {
    pick(lang, T_ERR_WRONG_EXTRACT_PW)
}
#[must_use]
pub const fn err_extract_entry(lang: Lang) -> &'static str {
    pick(lang, T_ERR_EXTRACT_ENTRY)
}
#[must_use]
pub const fn need_nested_ssp_short(lang: Lang) -> &'static str {
    pick(lang, T_NEED_NESTED_SSP_SHORT)
}
#[must_use]
pub const fn prompt_nested_file_pw(lang: Lang) -> &'static str {
    pick(lang, T_PROMPT_NESTED_FILE_PW)
}
#[must_use]
pub const fn prompt_session_pw_nested_file(lang: Lang) -> &'static str {
    pick(lang, T_PROMPT_SESSION_PW_NESTED_FILE)
}
#[must_use]
pub const fn err_decrypt_nested(lang: Lang) -> &'static str {
    pick(lang, T_ERR_DECRYPT_NESTED)
}

#[must_use]
pub fn format_stream_tfs1_header_err(err: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Error reading streaming TFS1 media header: {err}"),
        Lang::Ru => format!("Ошибка чтения заголовка потокового медиаконтейнера TFS1: {err}"),
        Lang::De => format!("Fehler beim Lesen des Streaming-TFS1-Mediaheaders: {err}"),
        Lang::Fr => format!("Erreur de lecture de l'en-tête média TFS1 en streaming : {err}"),
        Lang::Es => format!("Error al leer la cabecera multimedia TFS1 en streaming: {err}"),
        Lang::PtBr => format!("Erro ao ler cabeçalho de mídia TFS1 em streaming: {err}"),
        Lang::ZhCn => format!("读取流式 TFS1 媒体容器头失败：{err}"),
        Lang::Ja => format!("ストリーミング TFS1 メディアヘッダーの読み込みエラー: {err}"),
    }
}

#[must_use]
pub fn format_stream_tfs1_seek_err(err: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Error seeking streaming TFS1 media container: {err}"),
        Lang::Ru => format!("Ошибка перемотки потокового медиаконтейнера TFS1: {err}"),
        Lang::De => format!("Fehler beim Spulen im Streaming-TFS1-Mediacontainer: {err}"),
        Lang::Fr => format!("Erreur de positionnement dans le média TFS1 en streaming : {err}"),
        Lang::Es => format!("Error al buscar posición en el contenedor multimedia TFS1: {err}"),
        Lang::PtBr => format!("Erro ao posicionar o contêiner de mídia TFS1 em streaming: {err}"),
        Lang::ZhCn => format!("流式 TFS1 媒体容器定位失败：{err}"),
        Lang::Ja => format!("ストリーミング TFS1 メディアのシークエラー: {err}"),
    }
}

// ---------------------------------------------------------------------------
// `explorer_ops.rs` overlays & filename validation
// ---------------------------------------------------------------------------

const T_BTN_CONFIRM_ENTER: L8 = [
    "Confirm (Enter)",
    "Подтвердить (Enter)",
    "Bestätigen (Enter)",
    "Confirmer (Entrée)",
    "Confirmar (Enter)",
    "Confirmar (Enter)",
    "确认 (Enter)",
    "確定 (Enter)",
];
const T_BTN_CANCEL_ESC: L8 = [
    "Cancel (Esc)",
    "Отмена (Esc)",
    "Abbrechen (Esc)",
    "Annuler (Échap)",
    "Cancelar (Esc)",
    "Cancelar (Esc)",
    "取消 (Esc)",
    "キャンセル (Esc)",
];
const T_BTN_DELETE_ENTER: L8 = [
    "Delete (Enter)",
    "Удалить (Enter)",
    "Löschen (Enter)",
    "Supprimer (Entrée)",
    "Eliminar (Enter)",
    "Excluir (Enter)",
    "删除 (Enter)",
    "削除 (Enter)",
];
const T_BTN_OPEN_ENTER: L8 = [
    "Open (Enter)",
    "Открыть (Enter)",
    "Öffnen (Enter)",
    "Ouvrir (Entrée)",
    "Abrir (Enter)",
    "Abrir (Enter)",
    "打开 (Enter)",
    "開く (Enter)",
];
const T_DEL_OBJECT_PREFIX: L8 = [
    "Item: ",
    "Объект: ",
    "Objekt: ",
    "Élément : ",
    "Elemento: ",
    "Item: ",
    "对象：",
    "対象: ",
];
const T_DEL_DISK_FILE_TITLE: L8 = [
    "Confirm disk file deletion",
    "Подтверждение удаления файла с диска",
    "Löschen der Datei vom Datenträger bestätigen",
    "Confirmer la suppression du fichier sur disque",
    "Confirmar eliminación del archivo del disco",
    "Confirmar exclusão do arquivo do disco",
    "确认从磁盘删除文件",
    "ディスクからのファイル削除の確認",
];
const T_DEL_SHRED_ON: L8 = [
    "[✓] Shredder (CSPRNG + zeros + MFT rename, no Recycle Bin) (Space)",
    "[✓] Шреддер (CSPRNG + нули + MFT-имя, мимо Корзины) (Пробел)",
    "[✓] Schredder (CSPRNG + Nullen + MFT-Name, ohne Papierkorb) (Leertaste)",
    "[✓] Broyeur (CSPRNG + zéros + nom MFT, sans Corbeille) (Espace)",
    "[✓] Triturador (CSPRNG + ceros + nombre MFT, sin Papelera) (Espacio)",
    "[✓] Triturador (CSPRNG + zeros + nome MFT, sem Lixeira) (Espaço)",
    "[✓] 粉碎（CSPRNG + 零填充 + 随机 MFT 名，不进回收站）(空格)",
    "[✓] シュレッダー（CSPRNG + ゼロ上書き + MFT改名、ごみ箱なし）(Space)",
];
const T_DEL_SHRED_OFF: L8 = [
    "[ ] Shredder (CSPRNG + zeros + MFT rename, no Recycle Bin) (Space)",
    "[ ] Шреддер (CSPRNG + нули + MFT-имя, мимо Корзины) (Пробел)",
    "[ ] Schredder (CSPRNG + Nullen + MFT-Name, ohne Papierkorb) (Leertaste)",
    "[ ] Broyeur (CSPRNG + zéros + nom MFT, sans Corbeille) (Espace)",
    "[ ] Triturador (CSPRNG + ceros + nombre MFT, sin Papelera) (Espacio)",
    "[ ] Triturador (CSPRNG + zeros + nome MFT, sem Lixeira) (Espaço)",
    "[ ] 粉碎（CSPRNG + 零填充 + 随机 MFT 名，不进回收站）(空格)",
    "[ ] シュレッダー（CSPRNG + ゼロ上書き + MFT改名、ごみ箱なし）(Space)",
];
const T_DEL_EMPTY_DIR_TITLE: L8 = [
    "Confirm empty folder deletion",
    "Подтверждение удаления пустой папки",
    "Löschen des leeren Ordners bestätigen",
    "Confirmer la suppression du dossier vide",
    "Confirmar eliminación de carpeta vacía",
    "Confirmar exclusão de pasta vazia",
    "确认删除空文件夹",
    "空フォルダ削除の確認",
];
const T_DEL_EMPTY_DIR_PRIMARY: L8 = [
    "The empty folder will be deleted from disk (zero-overwrite does not apply).",
    "Пустая папка будет удалена с диска (перезапись нулями не применяется).",
    "Der leere Ordner wird gelöscht (Null-Überschreiben gilt nicht für Ordner).",
    "Le dossier vide sera supprimé du disque (l'écrasement par zéros ne s'applique pas).",
    "La carpeta vacía se eliminará del disco (no aplica sobrescritura con ceros).",
    "A pasta vazia será excluída do disco (sobrescrita com zeros não se aplica).",
    "空文件夹将从磁盘删除（不适用零覆盖）。",
    "空のフォルダをディスクから削除します（ゼロ上書きは適用されません）。",
];
const T_DEL_EMPTY_DIR_NOTICE: L8 = [
    "Only empty folders without nested files or symbolic links can be deleted.",
    "Удаляются только пустые папки без вложенных файлов и символических ссылок.",
    "Es werden nur leere Ordner ohne Dateien oder symbolische Links gelöscht.",
    "Seuls les dossiers vides sans fichiers ni liens symboliques sont supprimés.",
    "Solo se eliminan carpetas vacías sin archivos ni enlaces simbólicos.",
    "Apenas pastas vazias sem arquivos nem links simbólicos são excluídas.",
    "仅允许删除不含嵌套文件或符号链接的空文件夹。",
    "ファイルやシンボリックリンクを含まない空のフォルダのみ削除されます。",
];
const T_DEL_ARCH_TITLE: L8 = [
    "Confirm deletion from TFS2 ZIP vault",
    "Подтверждение удаления из TFS2 ZIP-сейфа",
    "Löschen aus dem TFS2-ZIP-Tresor bestätigen",
    "Confirmer la suppression du coffre ZIP TFS2",
    "Confirmar eliminación de la bóveda ZIP TFS2",
    "Confirmar exclusão do cofre ZIP TFS2",
    "确认从 TFS2 ZIP 保险库删除",
    "TFS2 ZIP 保管庫からの削除確認",
];
const T_DEL_ARCH_PRIMARY: L8 = [
    "The TFS2 ZIP update runs atomically in RAM (0 plaintext temp bytes on disk).",
    "Обновление TFS2 ZIP выполняется атомарно в RAM (0 байт открытых временных файлов).",
    "Das TFS2-ZIP-Update erfolgt atomar im RAM (0 Klartext-Temp-Bytes auf Datenträger).",
    "La mise à jour TFS2 ZIP s'effectue atomiquement en RAM (0 octet temporaire en clair).",
    "La actualización del ZIP TFS2 se realiza atómicamente en RAM (0 bytes temporales en claro).",
    "A atualização do ZIP TFS2 ocorre atomicamente na RAM (0 bytes temporários em claro).",
    "TFS2 ZIP 更新将在内存中原子完成（磁盘 0 字节明文临时文件）。",
    "TFS2 ZIP の更新は RAM 内でアトミックに実行されます（ディスクへの平文一時ファイル 0 バイト）。",
];
const T_DEL_ARCH_NOTICE: L8 = [
    "The source TFS2 file will be atomically replaced after recomputing HMAC-SHA256.",
    "Исходный файл TFS2 будет заменён атомарно после пересчёта HMAC-SHA256.",
    "Die TFS2-Datei wird nach Neuberechnung von HMAC-SHA256 atomar ersetzt.",
    "Le fichier TFS2 source sera remplacé atomiquement après recalcul HMAC-SHA256.",
    "El archivo TFS2 origen se reemplazará atómicamente tras recalcular HMAC-SHA256.",
    "O arquivo TFS2 original será substituído atomicamente após recalcular o HMAC-SHA256.",
    "重新计算 HMAC-SHA256 后将原子替换原 TFS2 文件。",
    "HMAC-SHA256 再計算後、元の TFS2 ファイルをアトミックに置き換えます。",
];

const T_NAME_EMPTY: L8 = [
    "Name cannot be empty.",
    "Имя не может быть пустым.",
    "Der Name darf nicht leer sein.",
    "Le nom ne peut pas être vide.",
    "El nombre no puede estar vacío.",
    "O nome não pode ficar vazio.",
    "名称不能为空。",
    "名前を入力してください。",
];
const T_NAME_DOTS: L8 = [
    "Invalid name ('.' and '..' are forbidden).",
    "Недопустимое имя ('.' и '..' запрещены).",
    "Ungültiger Name ('.' und '..' sind verboten).",
    "Nom invalide ('.' et '..' sont interdits).",
    "Nombre no válido ('.' y '..' están prohibidos).",
    "Nome inválido ('.' e '..' são proibidos).",
    "无效名称（禁止使用 '.' 和 '..'）。",
    "無効な名前です（'.' と '..' は禁止）。",
];
const T_NAME_TRAIL: L8 = [
    "A Windows filename cannot end with a dot or space.",
    "Имя в Windows не может оканчиваться точкой или пробелом.",
    "Ein Windows-Dateiname darf nicht mit Punkt oder Leerzeichen enden.",
    "Un nom de fichier Windows ne peut pas finir par un point ou un espace.",
    "Un nombre en Windows no puede terminar en punto o espacio.",
    "Um nome no Windows não pode terminar com ponto ou espaço.",
    "Windows 文件名不能以句点或空格结尾。",
    "Windows のファイル名はピリオドや空白で終われません。",
];
const T_NAME_TOO_LONG: L8 = [
    "Name is too long (maximum 200 bytes).",
    "Имя слишком длинное (максимум 200 байт).",
    "Name ist zu lang (maximal 200 Bytes).",
    "Nom trop long (200 octets maximum).",
    "El nombre es demasiado largo (máximo 200 bytes).",
    "O nome é muito longo (máximo de 200 bytes).",
    "名称过长（最多 200 字节）。",
    "名前が長すぎます（最大 200 バイト）。",
];
const T_NAME_BAD_CHARS: L8 = [
    "Name contains forbidden Windows path characters.",
    "Имя содержит запрещённые символы пути Windows.",
    "Der Name enthält unzulässige Windows-Pfadzeichen.",
    "Le nom contient des caractères de chemin Windows interdits.",
    "El nombre contiene caracteres de ruta de Windows prohibidos.",
    "O nome contém caracteres de caminho proibidos no Windows.",
    "名称包含 Windows 禁止的路径字符。",
    "名前に Windows で禁止されたパス文字が含まれています。",
];
const T_NAME_RESERVED: L8 = [
    "Name is reserved by Windows (CON/PRN/AUX/NUL/COM/LPT).",
    "Имя зарезервировано Windows (CON/PRN/AUX/NUL/COM/LPT).",
    "Name ist von Windows reserviert (CON/PRN/AUX/NUL/COM/LPT).",
    "Nom réservé par Windows (CON/PRN/AUX/NUL/COM/LPT).",
    "Nombre reservado por Windows (CON/PRN/AUX/NUL/COM/LPT).",
    "Nome reservado pelo Windows (CON/PRN/AUX/NUL/COM/LPT).",
    "该名称为 Windows 保留设备名 (CON/PRN/AUX/NUL/COM/LPT)。",
    "Windows の予約名です (CON/PRN/AUX/NUL/COM/LPT)。",
];

#[must_use]
pub const fn btn_confirm_enter(lang: Lang) -> &'static str {
    pick(lang, T_BTN_CONFIRM_ENTER)
}
#[must_use]
pub const fn btn_cancel_esc(lang: Lang) -> &'static str {
    pick(lang, T_BTN_CANCEL_ESC)
}
#[must_use]
pub const fn btn_delete_enter(lang: Lang) -> &'static str {
    pick(lang, T_BTN_DELETE_ENTER)
}
#[must_use]
pub const fn btn_open_enter(lang: Lang) -> &'static str {
    pick(lang, T_BTN_OPEN_ENTER)
}
#[must_use]
pub const fn del_object_prefix(lang: Lang) -> &'static str {
    pick(lang, T_DEL_OBJECT_PREFIX)
}
#[must_use]
pub const fn del_disk_file_title(lang: Lang) -> &'static str {
    pick(lang, T_DEL_DISK_FILE_TITLE)
}
#[must_use]
pub const fn del_shred_toggle(on: bool, lang: Lang) -> &'static str {
    if on {
        pick(lang, T_DEL_SHRED_ON)
    } else {
        pick(lang, T_DEL_SHRED_OFF)
    }
}
#[must_use]
pub const fn del_empty_dir_title(lang: Lang) -> &'static str {
    pick(lang, T_DEL_EMPTY_DIR_TITLE)
}
#[must_use]
pub const fn del_empty_dir_primary(lang: Lang) -> &'static str {
    pick(lang, T_DEL_EMPTY_DIR_PRIMARY)
}
#[must_use]
pub const fn del_empty_dir_notice(lang: Lang) -> &'static str {
    pick(lang, T_DEL_EMPTY_DIR_NOTICE)
}
#[must_use]
pub const fn del_arch_title(lang: Lang) -> &'static str {
    pick(lang, T_DEL_ARCH_TITLE)
}
#[must_use]
pub const fn del_arch_primary(lang: Lang) -> &'static str {
    pick(lang, T_DEL_ARCH_PRIMARY)
}
#[must_use]
pub const fn del_arch_notice(lang: Lang) -> &'static str {
    pick(lang, T_DEL_ARCH_NOTICE)
}
#[must_use]
pub const fn name_err_empty(lang: Lang) -> &'static str {
    pick(lang, T_NAME_EMPTY)
}
#[must_use]
pub const fn name_err_dots(lang: Lang) -> &'static str {
    pick(lang, T_NAME_DOTS)
}
#[must_use]
pub const fn name_err_trail(lang: Lang) -> &'static str {
    pick(lang, T_NAME_TRAIL)
}
#[must_use]
pub const fn name_err_too_long(lang: Lang) -> &'static str {
    pick(lang, T_NAME_TOO_LONG)
}
#[must_use]
pub const fn name_err_bad_chars(lang: Lang) -> &'static str {
    pick(lang, T_NAME_BAD_CHARS)
}
#[must_use]
pub const fn name_err_reserved(lang: Lang) -> &'static str {
    pick(lang, T_NAME_RESERVED)
}

// ---------------------------------------------------------------------------
// `fluent_explorer.rs` UI copy (toolbar, columns, popovers, status bar, overlays)
// ---------------------------------------------------------------------------

const T_CURTAIN_TITLE: L8 = [
    "Privacy curtain active",
    "Шторка конфиденциальности активна",
    "Sichtschutz aktiv",
    "Rideau de confidentialité actif",
    "Cortina de privacidad activa",
    "Cortina de privacidade ativa",
    "隐私遮罩已激活",
    "プライバシーカーテン有効",
];
const T_CURTAIN_SUB: L8 = [
    "Content hidden while unfocused. Zero bytes written to disk.",
    "Содержимое скрыто при потере фокуса. Ни один байт не записан на диск.",
    "Inhalt bei Fokusverlust verborgen. Null Bytes auf Datenträger geschrieben.",
    "Contenu masqué sans focus. Zéro octet écrit sur disque.",
    "Contenido oculto al perder el foco. Cero bytes escritos en disco.",
    "Conteúdo oculto sem foco. Zero bytes gravados em disco.",
    "失焦时已隐藏内容。未向磁盘写入任何字节。",
    "非フォーカス時は内容を非表示にします。ディスク書き込み 0 バイト。",
];
const T_CURTAIN_CTA: L8 = [
    "Return to Explorer (Space / Enter)",
    "Вернуться к проводнику (Пробел / Enter)",
    "Zurück zum Explorer (Leertaste / Enter)",
    "Revenir à l'Explorateur (Espace / Entrée)",
    "Volver al Explorador (Espacio / Enter)",
    "Voltar ao Explorador (Espaço / Enter)",
    "返回资源管理器（空格 / Enter）",
    "エクスプローラーに戻る（Space / Enter）",
];
const T_LOCKED_TITLE: L8 = [
    "Session locked — keys and RAM wiped",
    "Сеанс заблокирован — ключи и RAM очищены",
    "Sitzung gesperrt — Schlüssel und RAM gelöscht",
    "Session verrouillée — clés et RAM effacées",
    "Sesión bloqueada — claves y RAM borradas",
    "Sessão bloqueada — chaves e RAM apagadas",
    "会话已锁定 — 密钥与内存已擦除",
    "セッションロック済み — 鍵と RAM を消去しました",
];
const T_LOCKED_SUB: L8 = [
    "Master password and archive buffers were wiped from VirtualLock RAM.",
    "Мастер-пароль и буферы архивов удалены из защищённой памяти VirtualLock.",
    "Master-Passwort und Archivpuffer wurden aus dem VirtualLock-RAM gelöscht.",
    "Mot de passe maître et tampons d'archives effacés de la RAM VirtualLock.",
    "Contraseña maestra y búferes de contenedores borrados de la RAM VirtualLock.",
    "Senha mestra e buffers de contêineres apagados da RAM VirtualLock.",
    "主密码与压缩包缓冲区已从 VirtualLock 保护内存中清除。",
    "マスターパスワードとアーカイブバッファを VirtualLock RAM から消去しました。",
];
const T_LOCKED_CTA: L8 = [
    "Enter master password (Enter)",
    "Ввести мастер-пароль (Enter)",
    "Master-Passwort eingeben (Enter)",
    "Saisir le mot de passe maître (Entrée)",
    "Introducir contraseña maestra (Enter)",
    "Digitar senha mestra (Enter)",
    "输入主密码 (Enter)",
    "マスターパスワードを入力 (Enter)",
];

const T_CMD_CREATE: L8 = [
    "Create",
    "Создать",
    "Erstellen",
    "Créer",
    "Crear",
    "Criar",
    "新建",
    "新規作成",
];
const T_CMD_ADD_FILES: L8 = [
    "Add files",
    "Добавить файлы",
    "Dateien hinzufügen",
    "Ajouter fichiers",
    "Añadir archivos",
    "Adicionar arq.",
    "添加文件",
    "ファイル追加",
];
const T_CMD_EXTRACT: L8 = [
    "Extract",
    "Извлечь",
    "Entpacken",
    "Extraire",
    "Extraer",
    "Extrair",
    "提取",
    "抽出",
];
const T_CMD_RENAME: L8 = [
    "Rename",
    "Переименовать",
    "Umbenennen",
    "Renommer",
    "Renombrar",
    "Renomear",
    "重命名",
    "名前変更",
];
const T_CMD_DELETE: L8 = [
    "Delete",
    "Удалить",
    "Löschen",
    "Supprimer",
    "Eliminar",
    "Excluir",
    "删除",
    "削除",
];
const T_CMD_SECURITY: L8 = [
    "Security",
    "Защита",
    "Schutz",
    "Sécurité",
    "Seguridad",
    "Segurança",
    "安全",
    "保護",
];
const T_CMD_MORE: L8 = [
    "More",
    "Ещё",
    "Mehr",
    "Plus",
    "Más",
    "Mais",
    "更多",
    "その他",
];
const T_CMD_CLOSE: L8 = [
    "Close",
    "Закрыть",
    "Schließen",
    "Fermer",
    "Cerrar",
    "Fechar",
    "关闭",
    "閉じる",
];
const T_CMD_CANCEL: L8 = [
    "Cancel",
    "Отмена",
    "Abbruch",
    "Annuler",
    "Cancelar",
    "Cancelar",
    "取消",
    "中止",
];
const T_SEARCH_PH: L8 = [
    "Search in RAM...",
    "Поиск в RAM...",
    "Im RAM suchen...",
    "Chercher en RAM...",
    "Buscar en RAM...",
    "Buscar na RAM...",
    "在内存中搜索...",
    "RAM 内を検索...",
];
const T_CHK_RECURSIVE: L8 = [
    "All subfolders",
    "Во всех подпапках",
    "Alle Unterordner",
    "Sous-dossiers",
    "Subcarpetas",
    "Subpastas",
    "包含子文件夹",
    "サブフォルダ含む",
];
const T_BTN_HIDE: L8 = [
    "Hide",
    "Скрыть",
    "Ausbl.",
    "Masquer",
    "Ocultar",
    "Ocultar",
    "隐藏",
    "非表示",
];
const T_BTN_OFF: L8 = ["Off", "Выкл", "Aus", "Non", "Off", "Off", "关", "オフ"];
const T_TREE_HEADER: L8 = [
    "RAM VAULT",
    "ХРАНИЛИЩЕ В RAM",
    "RAM-TRESOR",
    "COFFRE EN RAM",
    "BÓVEDA EN RAM",
    "COFRE NA RAM",
    "内存保险库",
    "RAM 保管庫",
];
const T_COL_NAME: L8 = [
    "Name", "Имя", "Name", "Nom", "Nombre", "Nome", "名称", "名前",
];
const T_COL_FORMAT: L8 = [
    "Format",
    "Формат",
    "Format",
    "Format",
    "Formato",
    "Formato",
    "格式",
    "形式",
];
const T_COL_SIZE: L8 = [
    "Size",
    "Размер",
    "Größe",
    "Taille",
    "Tamaño",
    "Tamanho",
    "大小",
    "サイズ",
];
const T_COL_MODIFIED: L8 = [
    "Modified",
    "Изменён",
    "Geändert",
    "Modifié",
    "Modificado",
    "Modificado",
    "修改时间",
    "更新日時",
];
const T_EMPTY_SEARCH_TITLE: L8 = [
    "Nothing found",
    "Ничего не найдено",
    "Nichts gefunden",
    "Aucun résultat",
    "No se encontró nada",
    "Nada encontrado",
    "未找到任何匹配项",
    "一致する項目がありません",
];
const T_EMPTY_SEARCH_SUB: L8 = [
    "Change your search query or reset the active type filter.",
    "Измените поисковый запрос или сбросьте активный фильтр типов.",
    "Ändern Sie den Suchbegriff oder setzen Sie den Typfilter zurück.",
    "Modifiez votre recherche ou réinitialisez le filtre de type actif.",
    "Cambie su búsqueda o restablezca el filtro de tipo activo.",
    "Altere a pesquisa ou redefina o filtro de tipo ativo.",
    "请修改搜索关键词或重置当前类型筛选器。",
    "検索語句を変更するか、種類フィルターをリセットしてください。",
];
const T_EMPTY_DIR_TITLE: L8 = [
    "Folder is empty",
    "Папка пуста",
    "Ordner ist leer",
    "Le dossier est vide",
    "La carpeta está vacía",
    "A pasta está vazia",
    "文件夹为空",
    "フォルダは空です",
];
const T_EMPTY_DIR_SUB: L8 = [
    "Drop files here or click \"+ Create\" in the top command bar.",
    "Перетащите файлы сюда или нажмите «+ Создать» в верхней панели.",
    "Dateien hier ablegen oder oben auf „+ Erstellen“ klicken.",
    "Déposez des fichiers ici ou cliquez sur « + Créer » dans la barre supérieure.",
    "Suelte archivos aquí o haga clic en «+ Crear» en la barra superior.",
    "Solte arquivos aqui ou clique em \"+ Criar\" na barra superior.",
    "将文件拖放到此处，或点击顶部命令栏中的“+ 新建”。",
    "ここにファイルをドロップするか、上部の「+ 新規作成」をクリックしてください。",
];
const T_BTN_RESET_FILTER: L8 = [
    "Reset filter",
    "Сбросить фильтр",
    "Filter zurücksetzen",
    "Réinitialiser filtre",
    "Restablecer filtro",
    "Limpar filtro",
    "重置筛选",
    "フィルターをリセット",
];

// Create popover
const T_POP_NEW_TXT: L8 = [
    "New .txt in RAM",
    "Новый .txt в RAM",
    "Neue .txt im RAM",
    "Nouveau .txt en RAM",
    "Nuevo .txt en RAM",
    "Novo .txt na RAM",
    "新建内存 .txt",
    "新規 .txt (RAM)",
];
const T_POP_NEW_FOLDER: L8 = [
    "New folder",
    "Новая папка",
    "Neuer Ordner",
    "Nouveau dossier",
    "Nueva carpeta",
    "Nova pasta",
    "新建文件夹",
    "新規フォルダ",
];
const T_POP_NEW_ZIP_VAULT: L8 = [
    "New .zip.tfs2 vault",
    "Новый архив .zip.tfs2",
    "Neues .zip.tfs2-Archiv",
    "Nouvelle archive .zip.tfs2",
    "Nueva bóveda .zip.tfs2",
    "Novo cofre .zip.tfs2",
    "新建 .zip.tfs2 压缩库",
    "新規 .zip.tfs2 保管庫",
];

// Security popover
const T_WDA_OK: L8 = [
    "WDA active",
    "WDA активна",
    "WDA aktiv",
    "WDA actif",
    "WDA activo",
    "WDA ativo",
    "WDA 已启用",
    "WDA 有効",
];
const T_WDA_UNAVAIL: L8 = [
    "WDA unavailable",
    "WDA недоступна",
    "WDA inaktiv",
    "WDA indisponible",
    "WDA no disp.",
    "WDA indispon.",
    "WDA 不可用",
    "WDA 利用不可",
];
const T_SEC_POP_HDR: L8 = [
    "RAM session protection",
    "Защита сеанса в RAM",
    "RAM-Sitzungsschutz",
    "Protection de session RAM",
    "Protección de sesión RAM",
    "Proteção da sessão RAM",
    "内存会话保护",
    "RAM セッション保護",
];
const T_SEC_CURTAIN_T: L8 = [
    "Curtain on focus loss",
    "Шторка при потере фокуса",
    "Sichtschutz bei Fokusverlust",
    "Rideau à la perte de focus",
    "Cortina al perder el foco",
    "Cortina ao perder o foco",
    "失焦自动遮罩",
    "非フォーカス時に遮蔽",
];
const T_SEC_CURTAIN_S: L8 = [
    "Hides window when switching apps",
    "Скрывает окно при переключении",
    "Verbirgt Fenster beim Wechseln",
    "Masque la fenêtre au changement",
    "Oculta la ventana al cambiar",
    "Oculta a janela ao alternar",
    "切换窗口时自动隐藏内容",
    "アプリ切替時に画面を隠す",
];
const T_SEC_SHRED_T: L8 = [
    "Source shredder",
    "Шреддер исходников",
    "Quell-Schredder",
    "Broyeur de sources",
    "Triturador de orígenes",
    "Triturador de origens",
    "原文件粉碎",
    "元ファイル完全削除",
];
const T_SEC_SHRED_S: L8 = [
    "Delete original after verification",
    "Удалить оригинал после проверки",
    "Original nach Prüfung löschen",
    "Supprimer l'original après vérif.",
    "Eliminar original tras verificar",
    "Excluir original após verificação",
    "加密验证后销毁原文件",
    "検証後に元ファイルを削除",
];
const T_SEC_AUTOLOCK_T: L8 = [
    "Auto-lock",
    "Автоблокировка",
    "Auto-Sperre",
    "Verrouillage auto",
    "Bloqueo auto",
    "Bloqueio auto",
    "自动锁定",
    "自動ロック",
];
const T_CHIP_2M: L8 = [
    "2 min", "2 мин", "2 Min.", "2 min", "2 min", "2 min", "2 分钟", "2分",
];
const T_CHIP_5M: L8 = [
    "5 min", "5 мин", "5 Min.", "5 min", "5 min", "5 min", "5 分钟", "5分",
];
const T_CHIP_15M: L8 = [
    "15 min",
    "15 мин",
    "15 Min.",
    "15 min",
    "15 min",
    "15 min",
    "15 分钟",
    "15分",
];
const T_SEC_PASSGEN: L8 = [
    "Password generator",
    "Генератор паролей",
    "Passwortgenerator",
    "Générateur de mots de passe",
    "Generador de contraseñas",
    "Gerador de senhas",
    "密码生成器",
    "パスワード生成",
];
const T_SEC_CURTAIN_NOW: L8 = [
    "Show curtain now",
    "Показать шторку сейчас",
    "Sichtschutz jetzt zeigen",
    "Afficher le rideau maintenant",
    "Mostrar cortina ahora",
    "Mostrar cortina agora",
    "立即启用隐私遮罩",
    "今すぐカーテンを表示",
];
const T_SEC_LOCK_NOW: L8 = [
    "Lock session & wipe keys",
    "Заблокировать сеанс и очистить ключи",
    "Sitzung sperren & Schlüssel löschen",
    "Verrouiller session & effacer clés",
    "Bloquear sesión y borrar claves",
    "Bloquear sessão e limpar chaves",
    "锁定会话并擦除密钥",
    "セッションをロックし鍵を消去",
];

// More popover
const T_MORE_STOP_AUDIT: L8 = [
    "Stop integrity audit",
    "Остановить проверку",
    "Prüfung stoppen",
    "Arrêter la vérification",
    "Detener auditoría",
    "Parar auditoria",
    "停止完整性校验",
    "整合性監査を停止",
];
const T_MORE_START_AUDIT: L8 = [
    "Verify integrity (Audit)",
    "Проверить целостность (Аудит)",
    "Integrität prüfen (Audit)",
    "Vérifier l'intégrité (Audit)",
    "Verificar integridad (Auditoría)",
    "Verificar integridade (Auditoria)",
    "完整性校验（只读审计）",
    "整合性検証（監査）",
];
const T_MORE_SWITCH_DARK: L8 = [
    "Switch to Dark theme",
    "Переключить на тёмную тему",
    "Zu Dunkelmodus wechseln",
    "Passer au thème sombre",
    "Cambiar a tema oscuro",
    "Mudar para tema escuro",
    "切换为深色主题",
    "ダークテーマに切替",
];
const T_MORE_SWITCH_LIGHT: L8 = [
    "Switch to Light theme",
    "Переключить на светлую тему",
    "Zu Hellmodus wechseln",
    "Passer au thème clair",
    "Cambiar a tema claro",
    "Mudar para tema claro",
    "切换为浅色主题",
    "ライトテーマに切替",
];
const T_MORE_FILTERS: L8 = [
    "File type filters",
    "Фильтры по типу файлов",
    "Dateityp-Filter",
    "Filtres par type de fichier",
    "Filtros por tipo de archivo",
    "Filtros por tipo de arquivo",
    "按文件类型筛选",
    "ファイル種類フィルター",
];
const T_MORE_TREE: L8 = [
    "Folder sidebar tree",
    "Боковое дерево папок",
    "Ordner-Seitenleiste",
    "Arborescence latérale",
    "Árbol lateral de carpetas",
    "Árvore lateral de pastas",
    "侧边文件夹树",
    "フォルダツリー表示",
];

// Context menu
const T_CTX_OPEN_RAM: L8 = [
    "Open in RAM",
    "Открыть в RAM",
    "Im RAM öffnen",
    "Ouvrir en RAM",
    "Abrir en RAM",
    "Abrir na RAM",
    "在内存中打开",
    "RAM で開く",
];
const T_CTX_EXTRACT: L8 = [
    "Extract...",
    "Извлечь...",
    "Entpacken...",
    "Extraire...",
    "Extraer...",
    "Extrair...",
    "提取...",
    "抽出...",
];
const T_CTX_AUDIT: L8 = [
    "Verify integrity",
    "Проверить целостность",
    "Integrität prüfen",
    "Vérifier l'intégrité",
    "Verificar integridad",
    "Verificar integridade",
    "校验完整性",
    "整合性を検証",
];
const T_CTX_DELETE: L8 = [
    "Delete...",
    "Удалить...",
    "Löschen...",
    "Supprimer...",
    "Eliminar...",
    "Excluir...",
    "删除...",
    "削除...",
];

#[must_use]
pub const fn curtain_title(lang: Lang) -> &'static str {
    pick(lang, T_CURTAIN_TITLE)
}
#[must_use]
pub const fn curtain_sub(lang: Lang) -> &'static str {
    pick(lang, T_CURTAIN_SUB)
}
#[must_use]
pub const fn curtain_cta(lang: Lang) -> &'static str {
    pick(lang, T_CURTAIN_CTA)
}
#[must_use]
pub const fn locked_title(lang: Lang) -> &'static str {
    pick(lang, T_LOCKED_TITLE)
}
#[must_use]
pub const fn locked_sub(lang: Lang) -> &'static str {
    pick(lang, T_LOCKED_SUB)
}
#[must_use]
pub const fn locked_cta(lang: Lang) -> &'static str {
    pick(lang, T_LOCKED_CTA)
}
#[must_use]
pub const fn cmd_create(lang: Lang) -> &'static str {
    pick(lang, T_CMD_CREATE)
}
#[must_use]
pub const fn cmd_add_files(lang: Lang) -> &'static str {
    pick(lang, T_CMD_ADD_FILES)
}
#[must_use]
pub const fn cmd_extract(lang: Lang) -> &'static str {
    pick(lang, T_CMD_EXTRACT)
}
#[must_use]
pub const fn cmd_rename(lang: Lang) -> &'static str {
    pick(lang, T_CMD_RENAME)
}
#[must_use]
pub const fn cmd_delete(lang: Lang) -> &'static str {
    pick(lang, T_CMD_DELETE)
}
#[must_use]
pub const fn cmd_security(lang: Lang) -> &'static str {
    pick(lang, T_CMD_SECURITY)
}
#[must_use]
pub const fn cmd_more(lang: Lang) -> &'static str {
    pick(lang, T_CMD_MORE)
}
#[must_use]
pub const fn cmd_close(lang: Lang) -> &'static str {
    pick(lang, T_CMD_CLOSE)
}
#[must_use]
pub const fn cmd_cancel(lang: Lang) -> &'static str {
    pick(lang, T_CMD_CANCEL)
}
#[must_use]
pub const fn search_placeholder(lang: Lang) -> &'static str {
    pick(lang, T_SEARCH_PH)
}
#[must_use]
pub const fn chk_recursive(lang: Lang) -> &'static str {
    pick(lang, T_CHK_RECURSIVE)
}
#[must_use]
pub const fn btn_hide(lang: Lang) -> &'static str {
    pick(lang, T_BTN_HIDE)
}
#[must_use]
pub const fn btn_off(lang: Lang) -> &'static str {
    pick(lang, T_BTN_OFF)
}
#[must_use]
pub const fn tree_header(lang: Lang) -> &'static str {
    pick(lang, T_TREE_HEADER)
}
#[must_use]
pub const fn col_name(lang: Lang) -> &'static str {
    pick(lang, T_COL_NAME)
}
#[must_use]
pub const fn col_format(lang: Lang) -> &'static str {
    pick(lang, T_COL_FORMAT)
}
#[must_use]
pub const fn col_size(lang: Lang) -> &'static str {
    pick(lang, T_COL_SIZE)
}
#[must_use]
pub const fn col_modified(lang: Lang) -> &'static str {
    pick(lang, T_COL_MODIFIED)
}
#[must_use]
pub const fn empty_search_title(lang: Lang) -> &'static str {
    pick(lang, T_EMPTY_SEARCH_TITLE)
}
#[must_use]
pub const fn empty_search_sub(lang: Lang) -> &'static str {
    pick(lang, T_EMPTY_SEARCH_SUB)
}
#[must_use]
pub const fn empty_dir_title(lang: Lang) -> &'static str {
    pick(lang, T_EMPTY_DIR_TITLE)
}
#[must_use]
pub const fn empty_dir_sub(lang: Lang) -> &'static str {
    pick(lang, T_EMPTY_DIR_SUB)
}
#[must_use]
pub const fn btn_reset_filter(lang: Lang) -> &'static str {
    pick(lang, T_BTN_RESET_FILTER)
}
#[must_use]
pub const fn pop_new_txt(lang: Lang) -> &'static str {
    pick(lang, T_POP_NEW_TXT)
}
#[must_use]
pub const fn pop_new_folder(lang: Lang) -> &'static str {
    pick(lang, T_POP_NEW_FOLDER)
}
#[must_use]
pub const fn pop_new_zip_vault(lang: Lang) -> &'static str {
    pick(lang, T_POP_NEW_ZIP_VAULT)
}
#[must_use]
pub const fn wda_pill(ok: bool, lang: Lang) -> &'static str {
    if ok {
        pick(lang, T_WDA_OK)
    } else {
        pick(lang, T_WDA_UNAVAIL)
    }
}
#[must_use]
pub const fn sec_pop_header(lang: Lang) -> &'static str {
    pick(lang, T_SEC_POP_HDR)
}
#[must_use]
pub const fn sec_curtain_title(lang: Lang) -> &'static str {
    pick(lang, T_SEC_CURTAIN_T)
}
#[must_use]
pub const fn sec_curtain_sub(lang: Lang) -> &'static str {
    pick(lang, T_SEC_CURTAIN_S)
}
#[must_use]
pub const fn sec_shred_title(lang: Lang) -> &'static str {
    pick(lang, T_SEC_SHRED_T)
}
#[must_use]
pub const fn sec_shred_sub(lang: Lang) -> &'static str {
    pick(lang, T_SEC_SHRED_S)
}
#[must_use]
pub const fn sec_autolock_title(lang: Lang) -> &'static str {
    pick(lang, T_SEC_AUTOLOCK_T)
}
#[must_use]
pub const fn autolock_chip_labels(lang: Lang) -> [&'static str; 4] {
    [
        pick(lang, T_BTN_OFF),
        pick(lang, T_CHIP_2M),
        pick(lang, T_CHIP_5M),
        pick(lang, T_CHIP_15M),
    ]
}
#[must_use]
pub const fn sec_passgen(lang: Lang) -> &'static str {
    pick(lang, T_SEC_PASSGEN)
}
#[must_use]
pub const fn sec_curtain_now(lang: Lang) -> &'static str {
    pick(lang, T_SEC_CURTAIN_NOW)
}
#[must_use]
pub const fn sec_lock_now(lang: Lang) -> &'static str {
    pick(lang, T_SEC_LOCK_NOW)
}
#[must_use]
pub const fn more_audit_label(running: bool, lang: Lang) -> &'static str {
    if running {
        pick(lang, T_MORE_STOP_AUDIT)
    } else {
        pick(lang, T_MORE_START_AUDIT)
    }
}
#[must_use]
pub const fn more_theme_label(mode: ThemeMode, lang: Lang) -> &'static str {
    match mode {
        ThemeMode::Light => pick(lang, T_MORE_SWITCH_DARK),
        ThemeMode::Dark => pick(lang, T_MORE_SWITCH_LIGHT),
    }
}
#[must_use]
pub const fn more_filters(lang: Lang) -> &'static str {
    pick(lang, T_MORE_FILTERS)
}
#[must_use]
pub const fn more_tree(lang: Lang) -> &'static str {
    pick(lang, T_MORE_TREE)
}
#[must_use]
pub const fn ctx_open_ram(lang: Lang) -> &'static str {
    pick(lang, T_CTX_OPEN_RAM)
}
#[must_use]
pub const fn ctx_extract(lang: Lang) -> &'static str {
    pick(lang, T_CTX_EXTRACT)
}
#[must_use]
pub const fn ctx_audit(lang: Lang) -> &'static str {
    pick(lang, T_CTX_AUDIT)
}
#[must_use]
pub const fn ctx_delete(lang: Lang) -> &'static str {
    pick(lang, T_CTX_DELETE)
}

#[must_use]
pub fn status_autolock_text(remaining: Option<u64>, lang: Lang) -> String {
    remaining.map_or_else(
        || match lang {
            Lang::En => String::from("Auto-lock: Off"),
            Lang::Ru => String::from("Автоблок: Выкл"),
            Lang::De => String::from("Auto-Sperre: Aus"),
            Lang::Fr => String::from("Verrou auto : Non"),
            Lang::Es => String::from("Bloqueo auto: Off"),
            Lang::PtBr => String::from("Bloqueio auto: Off"),
            Lang::ZhCn => String::from("自动锁定：关"),
            Lang::Ja => String::from("自動ロック: オフ"),
        },
        |secs| {
            let (m, s) = (secs / 60, secs % 60);
            match lang {
                Lang::En => format!("Auto-lock {m:02}:{s:02}"),
                Lang::Ru => format!("Автоблок {m:02}:{s:02}"),
                Lang::De => format!("Auto-Sperre {m:02}:{s:02}"),
                Lang::Fr => format!("Verrou {m:02}:{s:02}"),
                Lang::Es => format!("Bloqueo {m:02}:{s:02}"),
                Lang::PtBr => format!("Bloqueio {m:02}:{s:02}"),
                Lang::ZhCn => format!("自动锁定 {m:02}:{s:02}"),
                Lang::Ja => format!("自動ロック {m:02}:{s:02}"),
            }
        },
    )
}

#[must_use]
pub fn status_ram_depth_prefix(ram_bytes: u64, depth: usize, lang: Lang) -> String {
    let sz = format_bytes(ram_bytes, lang);
    match lang {
        Lang::En => format!("RAM: {sz} • depth {depth}/3 • "),
        Lang::Ru => format!("RAM: {sz} • глубина {depth}/3 • "),
        Lang::De => format!("RAM: {sz} • Tiefe {depth}/3 • "),
        Lang::Fr => format!("RAM : {sz} • prof. {depth}/3 • "),
        Lang::Es | Lang::PtBr => format!("RAM: {sz} • prof. {depth}/3 • "),
        Lang::ZhCn => format!("内存：{sz} • 深度 {depth}/3 • "),
        Lang::Ja => format!("RAM: {sz} • 階層 {depth}/3 • "),
    }
}

#[must_use]
pub fn status_keys_prefix(count: usize, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Keys: {count} • "),
        Lang::Ru => format!("Ключей: {count} • "),
        Lang::De => format!("Schlüssel: {count} • "),
        Lang::Fr => format!("Clés : {count} • "),
        Lang::Es => format!("Claves: {count} • "),
        Lang::PtBr => format!("Chaves: {count} • "),
        Lang::ZhCn => format!("密钥：{count} • "),
        Lang::Ja => format!("鍵: {count} • "),
    }
}

const T_STATUS_SELECTED_PREFIX: L8 = [
    "  •  Selected: ",
    "  •  Выбран: ",
    "  •  Ausgewählt: ",
    "  •  Sélection : ",
    "  •  Seleccionado: ",
    "  •  Selecionado: ",
    "  •  已选：",
    "  •  選択: ",
];
const T_STATUS_AUDITING: L8 = [
    "  •  Auditing...",
    "  •  Аудит...",
    "  •  Prüfung...",
    "  •  Audit...",
    "  •  Auditando...",
    "  •  Auditando...",
    "  •  正在校验...",
    "  •  監査中...",
];

#[must_use]
pub const fn status_selected_prefix(lang: Lang) -> &'static str {
    pick(lang, T_STATUS_SELECTED_PREFIX)
}
#[must_use]
pub const fn status_auditing_suffix(lang: Lang) -> &'static str {
    pick(lang, T_STATUS_AUDITING)
}

pub fn push_status_clipboard_suffix(out: &mut String, secs: u64, lang: Lang) {
    match lang {
        Lang::En => {
            let _ = write!(out, "  •  Clipboard: {secs} s");
        }
        Lang::Ru => {
            let _ = write!(out, "  •  Буфер: {secs} с");
        }
        Lang::De => {
            let _ = write!(out, "  •  Zwischenablage: {secs} s");
        }
        Lang::Fr => {
            let _ = write!(out, "  •  Presse-papiers : {secs} s");
        }
        Lang::Es => {
            let _ = write!(out, "  •  Portapapeles: {secs} s");
        }
        Lang::PtBr => {
            let _ = write!(out, "  •  Área transf.: {secs} s");
        }
        Lang::ZhCn => {
            let _ = write!(out, "  •  剪贴板：{secs} 秒");
        }
        Lang::Ja => {
            let _ = write!(out, "  •  クリップボード: {secs}秒");
        }
    }
}

// ---------------------------------------------------------------------------
// `explorer_window.rs` banners, prompts, dialogs, workers, and audit summaries
// ---------------------------------------------------------------------------

const T_EXP_WDA_FAILED: L8 = [
    "WARNING: Windows rejected WDA_EXCLUDEFROMCAPTURE — screen capture protection is inactive!",
    "ВНИМАНИЕ: Windows отклонила WDA_EXCLUDEFROMCAPTURE — защита от снимков экрана не активна!",
    "WARNUNG: Windows lehnte WDA_EXCLUDEFROMCAPTURE ab — Aufnahmeschutz ist nicht aktiv!",
    "ATTENTION : Windows a refusé WDA_EXCLUDEFROMCAPTURE — protection anti-capture inactive !",
    "ATENCIÓN: Windows rechazó WDA_EXCLUDEFROMCAPTURE — protección anti-captura inactiva.",
    "ATENÇÃO: o Windows rejeitou WDA_EXCLUDEFROMCAPTURE — proteção contra captura inativa!",
    "警告：Windows 拒绝了 WDA_EXCLUDEFROMCAPTURE — 屏幕捕获保护未激活！",
    "警告: Windows が WDA_EXCLUDEFROMCAPTURE を拒否しました — 画面キャプチャ保護が無効です！",
];
const T_EXP_LOCKED_BANNER: L8 = [
    "Session locked: all keys and archive buffers wiped in RAM. Press Enter to unlock.",
    "Сессия заблокирована: все ключи и буферы архивов очищены в RAM. Нажмите Enter для разблокировки.",
    "Sitzung gesperrt: alle Schlüssel und Archivpuffer im RAM gelöscht. Enter zum Entsperren.",
    "Session verrouillée : clés et tampons d'archives effacés en RAM. Entrée pour déverrouiller.",
    "Sesión bloqueada: claves y búferes de contenedores borrados en RAM. Pulse Enter para desbloquear.",
    "Sessão bloqueada: chaves e buffers de contêineres apagados na RAM. Pressione Enter para desbloquear.",
    "会话已锁定：所有密钥和压缩包缓冲区已在内存中擦除。按 Enter 解锁。",
    "セッションがロックされました: すべての鍵とアーカイブバッファを RAM から消去しました。Enter で解除します。",
];
const T_EXP_IDLE_BANNER: L8 = [
    "Screen capture protection active • Explorer & archives in Zeroizing/VirtualLock RAM • 0 bytes on disk.",
    "Защита от захвата экрана активна • Проводник и архивы в Zeroizing/VirtualLock RAM • 0 байт на диске.",
    "Aufnahmeschutz aktiv • Explorer & Archive im Zeroizing/VirtualLock-RAM • 0 Bytes auf Datenträger.",
    "Protection anti-capture active • Explorateur & archives en RAM Zeroizing/VirtualLock • 0 octet sur disque.",
    "Protección anti-captura activa • Explorador y contenedores en RAM Zeroizing/VirtualLock • 0 bytes en disco.",
    "Proteção anti-captura ativa • Explorador e contêineres em RAM Zeroizing/VirtualLock • 0 bytes no disco.",
    "屏幕捕获保护已启用 • 资源管理器和压缩包运行于 Zeroizing/VirtualLock 内存 • 磁盘 0 字节。",
    "画面キャプチャ保護有効 • エクスプローラーとアーカイブは Zeroizing/VirtualLock RAM 内 • ディスク 0 バイト。",
];
const T_EXP_ERR_CREATE: L8 = [
    "Failed to create the Windows Secure Explorer window.",
    "Не удалось создать окно защищённого проводника Windows.",
    "Fenster des sicheren Windows-Explorers konnte nicht erstellt werden.",
    "Impossible de créer la fenêtre de l'Explorateur sécurisé Windows.",
    "No se pudo crear la ventana del Explorador seguro de Windows.",
    "Não foi possível criar a janela do Explorador seguro do Windows.",
    "无法创建 Windows 安全资源管理器窗口。",
    "Windows 安全エクスプローラーウィンドウを作成できませんでした。",
];
const T_EXP_SHRED_ON: L8 = [
    "Source file shredder ON (for \"Add files\" and \"+ Create -> New .zip.tfs2 vault\" strictly after crypto verification & confirmation).",
    "Шреддер исходных файлов ВКЛ (для «Добавить файлы» и «+ Создать → Новый архив .zip.tfs2» строго после криптопроверки и подтверждения).",
    "Quell-Schredder EIN (für „Dateien hinzufügen“ und „+ Erstellen → Neues .zip.tfs2-Archiv“ strikt nach Prüfung und Bestätigung).",
    "Broyeur de sources ACTIVÉ (pour « Ajouter fichiers » et « + Créer → Nouvelle archive .zip.tfs2 » strictement après vérification et confirmation).",
    "Triturador de orígenes ACTIVADO (para «Añadir archivos» y «+ Crear → Nueva bóveda .zip.tfs2» estrictamente tras verificación y confirmación).",
    "Triturador de origens ATIVADO (para \"Adicionar arquivos\" e \"+ Criar → Novo cofre .zip.tfs2\" estritamente após verificação e confirmação).",
    "原文件粉碎已开启（仅在“添加文件”和“+ 新建 → 新建 .zip.tfs2 压缩库”加密验证并确认后执行）。",
    "元ファイル完全削除 ON（「ファイル追加」「+ 新規作成 → 新規 .zip.tfs2 保管庫」の暗号検証と確認後のみ実行）。",
];
const T_EXP_SHRED_OFF: L8 = [
    "Source file shredder disabled (original files are kept).",
    "Шреддер исходных файлов отключён (исходники сохраняются).",
    "Quell-Schredder deaktiviert (Originaldateien bleiben erhalten).",
    "Broyeur de sources désactivé (les fichiers originaux sont conservés).",
    "Triturador de orígenes desactivado (los archivos originales se conservan).",
    "Triturador de origens desativado (os arquivos originais são mantidos).",
    "已关闭原文件粉碎（将保留原文件）。",
    "元ファイル完全削除は無効です（元ファイルは保持されます）。",
];
const T_EXP_RENAME_DISK_ONLY: L8 = [
    "Renaming is supported for a selected file or folder on disk.",
    "Переименование поддерживается для выбранного файла или папки на диске.",
    "Umbenennen wird für eine ausgewählte Datei oder einen Ordner auf dem Datenträger unterstützt.",
    "Le renommage est pris en charge pour un fichier ou dossier sélectionné sur disque.",
    "El cambio de nombre solo se admite para un archivo o carpeta seleccionada en disco.",
    "A renomeação é suportada para um arquivo ou pasta selecionada no disco.",
    "仅支持重命名磁盘上选中的文件或文件夹。",
    "名前変更はディスク上の選択したファイルまたはフォルダでのみ利用できます。",
];
const T_EXP_TFS1_OPTIN_TITLE: L8 = [
    "Legacy TFS1 format without MAC",
    "Устаревший формат TFS1 без MAC",
    "Veraltetes TFS1-Format ohne MAC",
    "Format TFS1 hérité sans MAC",
    "Formato TFS1 heredado sin MAC",
    "Formato TFS1 legado sem MAC",
    "无 MAC 的旧版 TFS1 格式",
    "MAC なしの旧形式 TFS1",
];
const T_EXP_TFS1_OPTIN_MSG: L8 = [
    "This container uses legacy TFS1 without MAC integrity verification (tampering cannot be detected).\n\nAllow opening legacy TFS1 containers in this Explorer session?",
    "Контейнер использует устаревший формат TFS1 без проверки целостности MAC (возможна подмена данных без обнаружения).\n\nРазрешить открытие устаревших TFS1 в этой сессии Проводника?",
    "Dieser Container nutzt veraltetes TFS1 ohne MAC-Integritätsprüfung (Manipulationen werden nicht erkannt).\n\nÖffnen veralteter TFS1-Container in dieser Explorer-Sitzung erlauben?",
    "Ce conteneur utilise le format TFS1 hérité sans vérification MAC (une altération peut passer inaperçue).\n\nAutoriser l'ouverture de TFS1 hérités dans cette session ?",
    "Este contenedor usa TFS1 heredado sin verificación de integridad MAC (no detecta alteraciones).\n\n¿Permitir abrir contenedores TFS1 heredados en esta sesión?",
    "Este contêiner usa TFS1 legado sem verificação de integridade MAC (adulterações não são detectadas).\n\nPermitir abrir contêineres TFS1 legados nesta sessão?",
    "此容器使用不含 MAC 完整性校验的旧版 TFS1 格式（无法检测数据篡改）。\n\n是否允许在当前资源管理器会话中打开旧版 TFS1 容器？",
    "このコンテナは MAC 整合性検証のない旧形式 TFS1 を使用しています（改ざんを検出できません）。\n\nこのエクスプローラーセッションで旧形式 TFS1 を開くことを許可しますか？",
];
const T_EXP_TFS1_CANCELLED: L8 = [
    "Opening legacy TFS1 container without MAC cancelled.",
    "Открытие устаревшего формата TFS1 без MAC отменено.",
    "Öffnen des veralteten TFS1-Formats ohne MAC abgebrochen.",
    "Ouverture du format TFS1 hérité sans MAC annulée.",
    "Apertura de formato TFS1 heredado sin MAC cancelada.",
    "Abertura do formato TFS1 legado sem MAC cancelada.",
    "已取消打开无 MAC 的旧版 TFS1 容器。",
    "MAC なしの旧形式 TFS1 を開く操作をキャンセルしました。",
];
const T_EXP_ZIPCRYPTO_TITLE: L8 = [
    "Legacy ZipCrypto encryption",
    "Устаревшее шифрование ZipCrypto",
    "Veraltete ZipCrypto-Verschlüsselung",
    "Chiffrement ZipCrypto hérité",
    "Cifrado ZipCrypto heredado",
    "Criptografia ZipCrypto legada",
    "旧版弱加密 ZipCrypto",
    "旧式の ZipCrypto 暗号化",
];
const T_EXP_ZIPCRYPTO_MSG: L8 = [
    "This archive entry uses the cryptographically weak legacy PKWARE ZipCrypto algorithm.\n\nAllow reading ZipCrypto in protected RAM during this Explorer session?",
    "Элемент архива использует устаревший криптографически слабый алгоритм PKWARE ZipCrypto.\n\nРазрешить чтение ZipCrypto в защищённой RAM в этой сессии Проводника?",
    "Dieser Archiveintrag nutzt das kryptografisch schwache PKWARE-ZipCrypto-Verfahren.\n\nLesen von ZipCrypto im geschützten RAM in dieser Explorer-Sitzung erlauben?",
    "Cette entrée d'archive utilise l'algorithme faible PKWARE ZipCrypto.\n\nAutoriser la lecture ZipCrypto en RAM protégée dans cette session ?",
    "Esta entrada usa el algoritmo débil heredado PKWARE ZipCrypto.\n\n¿Permitir leer ZipCrypto en RAM protegida durante esta sesión?",
    "Esta entrada usa o algoritmo legado fraco PKWARE ZipCrypto.\n\nPermitir leitura de ZipCrypto na RAM protegida nesta sessão?",
    "此压缩包条目使用加密强度较弱的旧版 PKWARE ZipCrypto 算法。\n\n是否允许在当前会话的受保护内存中读取 ZipCrypto 条目？",
    "このアーカイブ項目は暗号学的に脆弱な旧式 PKWARE ZipCrypto を使用しています。\n\nこのセッション中、保護 RAM での ZipCrypto 読み込みを許可しますか？",
];
const T_EXP_ZIPCRYPTO_CANCELLED: L8 = [
    "Reading weak ZipCrypto entry cancelled.",
    "Чтение элемента со слабым шифрованием ZipCrypto отменено.",
    "Lesen des schwachen ZipCrypto-Eintrags abgebrochen.",
    "Lecture de l'entrée ZipCrypto faible annulée.",
    "Lectura de la entrada ZipCrypto débil cancelada.",
    "Leitura da entrada ZipCrypto fraca cancelada.",
    "已取消读取弱加密 ZipCrypto 条目。",
    "脆弱な ZipCrypto 項目の読み込みをキャンセルしました。",
];
const T_EXP_ARCH_OPENED: L8 = [
    "Archive opened in protected RAM (streaming mode, 0 bytes on disk).",
    "Архив открыт в защищённой RAM (потоковый режим, 0 байт на диске).",
    "Archiv im geschützten RAM geöffnet (Streaming-Modus, 0 Bytes auf Datenträger).",
    "Archive ouverte en RAM protégée (mode streaming, 0 octet sur disque).",
    "Archivo comprimido abierto en RAM protegida (modo streaming, 0 bytes en disco).",
    "Arquivo compactado aberto na RAM protegida (modo streaming, 0 bytes no disco).",
    "已在受保护内存中打开压缩包（流式模式，磁盘 0 字节）。",
    "保護 RAM 内でアーカイブを開きました（ストリーミング、ディスク 0 バイト）。",
];
const T_EXP_NESTED_ARCH_OPENED: L8 = [
    "Nested archive opened in RAM (shared memory budget, 0 bytes on disk).",
    "Вложенный архив открыт в RAM (общий лимит памяти, 0 байт на диске).",
    "Verschachteltes Archiv im RAM geöffnet (gemeinsames Speicherbudget, 0 Bytes auf Datenträger).",
    "Archive imbriquée ouverte en RAM (budget mémoire partagé, 0 octet sur disque).",
    "Archivo comprimido anidado abierto en RAM (presupuesto compartido, 0 bytes en disco).",
    "Arquivo compactado aninhado aberto na RAM (orçamento compartilhado, 0 bytes no disco).",
    "已在内存中打开嵌套压缩包（共享内存限额，磁盘 0 字节）。",
    "ネストされたアーカイブを RAM で開きました（共有メモリ上限、ディスク 0 バイト）。",
];
const T_EXP_NESTED_ENC_ARCH_OPENED: L8 = [
    "Nested encrypted archive opened in RAM (shared memory budget, 0 bytes on disk).",
    "Вложенный зашифрованный архив открыт в RAM (общий лимит памяти, 0 байт на диске).",
    "Verschachteltes verschlüsseltes Archiv im RAM geöffnet (gemeinsames Budget, 0 Bytes auf Datenträger).",
    "Archive chiffrée imbriquée ouverte en RAM (budget partagé, 0 octet sur disque).",
    "Archivo comprimido cifrado anidado abierto en RAM (presupuesto compartido, 0 bytes en disco).",
    "Arquivo compactado criptografado aninhado aberto na RAM (orçamento compartilhado, 0 bytes no disco).",
    "已在内存中打开嵌套加密压缩包（共享内存限额，磁盘 0 字节）。",
    "ネストされた暗号化アーカイブを RAM で開きました（共有メモリ上限、ディスク 0 バイト）。",
];

// Viewer callback errors & ZIP save messages
const T_EXP_CB_ITEM_NOT_FOUND: L8 = [
    "Selected archive entry was not found.",
    "Выбранный элемент архива не найден.",
    "Ausgewählter Archiveintrag wurde nicht gefunden.",
    "L'entrée d'archive sélectionnée est introuvable.",
    "No se encontró la entrada del archivo comprimido seleccionada.",
    "A entrada do arquivo compactado selecionada não foi encontrada.",
    "未找到选中的压缩包条目。",
    "選択されたアーカイブ項目が見つかりません。",
];
const T_EXP_CB_WIN_CLOSED: L8 = [
    "Explorer window is already closed.",
    "Окно проводника уже закрыто.",
    "Explorer-Fenster ist bereits geschlossen.",
    "La fenêtre de l'Explorateur est déjà fermée.",
    "La ventana del Explorador ya está cerrada.",
    "A janela do Explorador já está fechada.",
    "资源管理器窗口已关闭。",
    "エクスプローラーウィンドウは既に閉じています。",
];
const T_EXP_CB_BUSY_SWITCH: L8 = [
    "Explorer is busy with an operation/dialog or locked: switching archive items is unavailable.",
    "Окно проводника занято операцией/диалогом или сессия заблокирована: переключение файла в архиве недоступно.",
    "Explorer ist beschäftigt oder gesperrt: Dateiauswahl im Archiv nicht verfügbar.",
    "Explorateur occupé ou session verrouillée : impossible de changer d'élément dans l'archive.",
    "El Explorador está ocupado o bloqueado: no se puede cambiar de archivo en el contenedor.",
    "O Explorador está ocupado ou bloqueado: troca de arquivo no contêiner indisponível.",
    "资源管理器正忙于操作/对话框或会话已锁定：无法切换压缩包内文件。",
    "エクスプローラーが処理中またはロック中のため、アーカイブ内のファイル切替ができません。",
];
const T_EXP_CB_ITEM_GONE: L8 = [
    "Archive entry no longer exists.",
    "Элемент архива больше не существует.",
    "Der Archiveintrag existiert nicht mehr.",
    "L'entrée d'archive n'existe plus.",
    "La entrada del archivo comprimido ya no existe.",
    "A entrada do arquivo compactado não existe mais.",
    "压缩包条目已不存在。",
    "アーカイブ項目は既に存在しません。",
];
const T_EXP_CB_TFS1_FROM_EXP: L8 = [
    "Entry uses legacy TFS1 without MAC — open it from Explorer with explicit confirmation.",
    "Элемент использует устаревший формат TFS1 без MAC — откройте его из окна Проводника с явным подтверждением.",
    "Eintrag nutzt veraltetes TFS1 ohne MAC — bitte im Explorer explizit bestätigen.",
    "L'entrée utilise TFS1 hérité sans MAC — ouvrez-la depuis l'Explorateur avec confirmation.",
    "La entrada usa TFS1 heredado sin MAC — ábrala desde el Explorador con confirmación.",
    "A entrada usa TFS1 legado sem MAC — abra no Explorador com confirmação explícita.",
    "此条目使用无 MAC 的旧版 TFS1 — 请从资源管理器窗口显式确认后打开。",
    "MAC なしの旧形式 TFS1 です — エクスプローラーから明示的な確認を経て開いてください。",
];
const T_EXP_CB_ZIPCRYPTO_FROM_EXP: L8 = [
    "Entry uses weak legacy ZipCrypto — open it from Explorer with explicit confirmation.",
    "Элемент использует устаревшее слабое шифрование ZipCrypto — откройте его из окна Проводника с явным подтверждением.",
    "Eintrag nutzt schwaches ZipCrypto — bitte im Explorer explizit bestätigen.",
    "L'entrée utilise ZipCrypto faible — ouvrez-la depuis l'Explorateur avec confirmation.",
    "La entrada usa ZipCrypto débil — ábrala desde el Explorador con confirmación.",
    "A entrada usa ZipCrypto fraco — abra no Explorador com confirmação explícita.",
    "此条目使用弱加密 ZipCrypto — 请从资源管理器窗口显式确认后打开。",
    "脆弱な ZipCrypto を使用しています — エクスプローラーから明示的な確認を経て開いてください。",
];
const T_EXP_CB_NESTED_RO: L8 = [
    "Editing nested encrypted containers inside an archive is forbidden (read-only).",
    "Редактирование вложенных шифроконтейнеров внутри архива запрещено (только для чтения).",
    "Bearbeiten verschachtelter verschlüsselter Container in Archiven ist gesperrt (schreibgeschützt).",
    "La modification de conteneurs chiffrés imbriqués dans une archive est interdite (lecture seule).",
    "No se permite editar contenedores cifrados anidados dentro de un archivo comprimido (solo lectura).",
    "Não é permitido editar contêineres criptografados aninhados dentro de um arquivo compactado (somente leitura).",
    "禁止编辑压缩包内的嵌套加密容器（只读模式）。",
    "アーカイブ内のネストされた暗号化コンテナは編集できません（読み取り専用）。",
];
const T_EXP_CB_ZIP_SAVED: L8 = [
    "Changes atomically saved to the TFS2 ZIP vault (0 plaintext bytes on disk).",
    "Изменения атомарно сохранены в TFS2 ZIP-сейф (0 байт на диске).",
    "Änderungen atomar im TFS2-ZIP-Tresor gespeichert (0 Klartext-Bytes auf Datenträger).",
    "Modifications enregistrées atomiquement dans le coffre ZIP TFS2 (0 octet en clair sur disque).",
    "Cambios guardados atómicamente en la bóveda ZIP TFS2 (0 bytes en claro en disco).",
    "Alterações salvas atomicamente no cofre ZIP TFS2 (0 bytes em claro no disco).",
    "更改已原子保存到 TFS2 ZIP 保险库（磁盘 0 字节明文）。",
    "変更を TFS2 ZIP 保管庫へアトミックに保存しました（ディスクへの平文書き込み 0 バイト）。",
];
const T_EXP_CB_BUSY_SAVE: L8 = [
    "Explorer is busy or session is locked: ZIP vault update cancelled.",
    "Окно проводника занято операцией/диалогом или сессия заблокирована: обновление ZIP-сейфа отменено.",
    "Explorer ist beschäftigt oder gesperrt: ZIP-Tresor-Update abgebrochen.",
    "Explorateur occupé ou verrouillé : mise à jour du coffre ZIP annulée.",
    "El Explorador está ocupado o bloqueado: actualización de bóveda ZIP cancelada.",
    "O Explorador está ocupado ou bloqueado: atualização do cofre ZIP cancelada.",
    "资源管理器正忙或会话已锁定：已取消 ZIP 保险库更新。",
    "エクスプローラーが処理中またはロック中のため ZIP 保管庫の更新を中止しました。",
];
const T_EXP_CB_ROOT_ZIP_ONLY: L8 = [
    "Atomic editing is supported only for a root TFS2 ZIP vault.",
    "Атомарное изменение поддерживается только для корневого TFS2 ZIP-сейфа.",
    "Atomares Bearbeiten wird nur für einen Stamm-TFS2-ZIP-Tresor unterstützt.",
    "L'édition atomique n'est prise en charge que pour un coffre ZIP TFS2 racine.",
    "La edición atómica solo se admite para una bóveda ZIP TFS2 raíz.",
    "A edição atômica é suportada apenas para um cofre ZIP TFS2 raiz.",
    "仅根目录的 TFS2 ZIP 保险库支持原子编辑。",
    "アトミック編集はルートの TFS2 ZIP 保管庫でのみサポートされます。",
];
const T_EXP_NO_TFS2_PW_IN_KEYRING: L8 = [
    "No TFS2 password found in the session keyring to update the ZIP vault.",
    "Не найден пароль TFS2 в связке ключей сессии для обновления ZIP-сейфа.",
    "Kein TFS2-Passwort im Sitzungs-Schlüsselbund für das ZIP-Tresor-Update gefunden.",
    "Aucun mot de passe TFS2 trouvé dans le trousseau de session pour mettre à jour le coffre ZIP.",
    "No se encontró ninguna contraseña TFS2 en el llavero de sesión para actualizar la bóveda ZIP.",
    "Nenhuma senha TFS2 encontrada no chaveiro da sessão para atualizar o cofre ZIP.",
    "会话密钥环中未找到用于更新 ZIP 保险库的 TFS2 密码。",
    "ZIP 保管庫を更新するための TFS2 パスワードがセッションキーリングに見つかりません。",
];

// Opening files, session unlock, PasswordGen, New .txt
const T_EXP_PLAIN_FILE_NO_EXT: L8 = [
    "Plain unencrypted file: PcCryptor never launches external apps (open encrypted files or archives).",
    "Обычный незашифрованный файл: PcCryptor никогда не запускает внешние программы (открывайте зашифрованные файлы или архивы).",
    "Unverschlüsselte Datei: PcCryptor startet niemals externe Programme (öffnen Sie verschlüsselte Dateien oder Archive).",
    "Fichier non chiffré : PcCryptor ne lance jamais d'applications externes (ouvrez des fichiers chiffrés ou des archives).",
    "Archivo sin cifrar: PcCryptor nunca inicia programas externos (abra archivos cifrados o comprimidos).",
    "Arquivo não criptografado: o PcCryptor nunca inicia aplicativos externos (abra arquivos criptografados ou compactados).",
    "普通未加密文件：PcCryptor 绝不调用外部程序（请打开加密文件或压缩包）。",
    "非暗号化ファイル: PcCryptor は外部アプリを起動しません（暗号化ファイルまたはアーカイブを開いてください）。",
];
const T_EXP_PROMPT_OPEN_FILE: L8 = [
    "Enter password (or .age key) to open the file in protected RAM:",
    "Введите пароль (или ключ .age) для открытия файла в защищённой RAM:",
    "Passwort (oder .age-Schlüssel) zum Öffnen der Datei im geschützten RAM eingeben:",
    "Saisissez le mot de passe (ou clé .age) pour ouvrir le fichier en RAM protégée :",
    "Introduzca la contraseña (o clave .age) para abrir el archivo en RAM protegida:",
    "Digite a senha (ou chave .age) para abrir o arquivo na RAM protegida:",
    "请输入密码（或 .age 密钥）以在受保护内存中打开文件：",
    "保護 RAM でファイルを開くためのパスワード（または .age 鍵）を入力してください:",
];
const T_EXP_PROMPT_UNLOCK_MASTER: L8 = [
    "Session locked. Enter master password to unlock:",
    "Сессия заблокирована. Введите мастер-пароль для разблокировки:",
    "Sitzung gesperrt. Master-Passwort zum Entsperren eingeben:",
    "Session verrouillée. Saisissez le mot de passe maître pour déverrouiller :",
    "Sesión bloqueada. Introduzca la contraseña maestra para desbloquear:",
    "Sessão bloqueada. Digite a senha mestra para desbloquear:",
    "会话已锁定。请输入主密码以解锁：",
    "セッションがロックされています。マスターパスワードを入力して解除してください:",
];
const T_EXP_PROMPT_UNLOCK_CONTINUE: L8 = [
    "Session locked. Enter master password to continue:",
    "Сессия заблокирована. Введите мастер-пароль для продолжения:",
    "Sitzung gesperrt. Master-Passwort zum Fortfahren eingeben:",
    "Session verrouillée. Saisissez le mot de passe maître pour continuer :",
    "Sesión bloqueada. Introduzca la contraseña maestra para continuar:",
    "Sessão bloqueada. Digite a senha mestra para continuar:",
    "会话已锁定。请输入主密码以继续：",
    "セッションがロックされています。続行するにはマスターパスワードを入力してください:",
];
const T_EXP_SESSION_UNLOCKED: L8 = [
    "Session unlocked (master password protected in VirtualLock RAM).",
    "Сессия разблокирована (мастер-пароль защищён в VirtualLock RAM).",
    "Sitzung entsperrt (Master-Passwort im VirtualLock-RAM geschützt).",
    "Session déverrouillée (mot de passe maître protégé en RAM VirtualLock).",
    "Sesión desbloqueada (contraseña maestra protegida en RAM VirtualLock).",
    "Sessão desbloqueada (senha mestra protegida na RAM VirtualLock).",
    "会话已解锁（主密码受 VirtualLock 内存保护）。",
    "セッションを解除しました（マスターパスワードは VirtualLock RAM で保護）。",
];
const T_EXP_PWGEN_CORRUPT: L8 = [
    "Generated password buffer is corrupted in memory.",
    "Сгенерированный пароль повреждён в памяти.",
    "Generierter Passwortpuffer im Speicher beschädigt.",
    "Le tampon du mot de passe généré est corrompu en mémoire.",
    "El búfer de la contraseña generada está dañado en memoria.",
    "O buffer da senha gerada está corrompido na memória.",
    "生成的密码缓冲区在内存中已损坏。",
    "生成されたパスワードバッファがメモリ内で破損しています。",
];
const T_EXP_NEW_TXT_WHERE: L8 = [
    "Creating a new .txt is supported in a disk folder or root TFS2 ZIP vault.",
    "Создание нового .txt поддерживается в папке на диске или в корневом TFS2 ZIP-сейфе.",
    "Neue .txt-Dateien werden im Ordner oder im Stamm-TFS2-ZIP-Tresor unterstützt.",
    "La création d'un .txt est prise en charge dans un dossier disque ou un coffre ZIP TFS2 racine.",
    "La creación de un .txt se admite en una carpeta de disco o bóveda ZIP TFS2 raíz.",
    "A criação de um .txt é suportada em pasta de disco ou cofre ZIP TFS2 raiz.",
    "仅支持在磁盘文件夹或根 TFS2 ZIP 保险库中新建 .txt 文件。",
    "新規 .txt 作成はディスクフォルダまたはルート TFS2 ZIP 保管庫でのみ利用できます。",
];
const T_EXP_NEW_TXT_TITLE: L8 = [
    "New encrypted .txt in RAM (TFS2)",
    "Новый зашифрованный .txt в RAM (TFS2)",
    "Neue verschlüsselte .txt im RAM (TFS2)",
    "Nouveau .txt chiffré en RAM (TFS2)",
    "Nuevo .txt cifrado en RAM (TFS2)",
    "Novo .txt criptografado na RAM (TFS2)",
    "新建内存加密 .txt (TFS2)",
    "新規暗号化 .txt (RAM / TFS2)",
];
const T_EXP_NEW_TXT_HINT: L8 = [
    "Enter filename (e.g. notes.txt) — 0 plaintext bytes on disk",
    "Введите имя файла (например: notes.txt) — 0 байт открытого текста на диске",
    "Dateiname eingeben (z. B. notes.txt) — 0 Klartext-Bytes auf Datenträger",
    "Nom du fichier (ex. notes.txt) — 0 octet en clair sur disque",
    "Nombre del archivo (ej. notes.txt) — 0 bytes en claro en disco",
    "Nome do arquivo (ex.: notes.txt) — 0 bytes em claro no disco",
    "输入文件名（例如 notes.txt）— 磁盘 0 字节明文",
    "ファイル名を入力（例: notes.txt）— ディスクへの平文書き込み 0 バイト",
];
const T_EXP_NEW_TXT_ROOT_ZIP_ONLY: L8 = [
    "Creating .txt inside an archive is supported only for a root TFS2 ZIP vault.",
    "Создание .txt внутри архива поддерживается только для корневого TFS2 ZIP-сейфа.",
    "Erstellen von .txt in Archiven wird nur im Stamm-TFS2-ZIP-Tresor unterstützt.",
    "La création d'un .txt dans une archive n'est prise en charge que dans un coffre ZIP TFS2 racine.",
    "Crear .txt dentro de un archivo comprimido solo se admite en una bóveda ZIP TFS2 raíz.",
    "Criar .txt dentro de um arquivo compactado é suportado apenas em um cofre ZIP TFS2 raiz.",
    "仅支持在根 TFS2 ZIP 保险库内创建 .txt。",
    "アーカイブ内での .txt 作成はルート TFS2 ZIP 保管庫でのみ対応しています。",
];
const T_EXP_PROMPT_NEW_TXT_PW: L8 = [
    "Enter TFS2 password to save the new encrypted .txt:",
    "Введите пароль TFS2 для сохранения нового зашифрованного .txt:",
    "TFS2-Passwort zum Speichern der neuen verschlüsselten .txt eingeben:",
    "Saisissez le mot de passe TFS2 pour enregistrer le nouveau .txt chiffré :",
    "Introduzca la contraseña TFS2 para guardar el nuevo .txt cifrado:",
    "Digite a senha TFS2 para salvar o novo .txt criptografado:",
    "请输入用于保存新加密 .txt 的 TFS2 密码：",
    "新しい暗号化 .txt を保存するための TFS2 パスワードを入力してください:",
];
const T_EXP_ENC_FILE_EXISTS: L8 = [
    "An encrypted file with this name already exists in the current folder.",
    "Зашифрованный файл с таким именем уже существует в текущей папке.",
    "Eine verschlüsselte Datei mit diesem Namen existiert bereits in diesem Ordner.",
    "Un fichier chiffré portant ce nom existe déjà dans ce dossier.",
    "Ya existe un archivo cifrado con ese nombre en la carpeta actual.",
    "Já existe um arquivo criptografado com esse nome na pasta atual.",
    "当前文件夹中已存在同名加密文件。",
    "現在のフォルダに同じ名前の暗号化ファイルが既に存在します。",
];
const T_EXP_NEW_TXT_OPENED_DISK: L8 = [
    "Opened new .txt in RAM (0 bytes on disk until Ctrl+S to TFS2).",
    "Открыт новый .txt в RAM (0 байт на диске до Ctrl+S в TFS2).",
    "Neue .txt im RAM geöffnet (0 Bytes auf Datenträger bis Strg+S in TFS2).",
    "Nouveau .txt ouvert en RAM (0 octet sur disque jusqu'à Ctrl+S en TFS2).",
    "Nuevo .txt abierto en RAM (0 bytes en disco hasta Ctrl+S en TFS2).",
    "Novo .txt aberto na RAM (0 bytes no disco até Ctrl+S em TFS2).",
    "已在内存中打开新 .txt（按 Ctrl+S 保存为 TFS2 前磁盘 0 字节）。",
    "新規 .txt を RAM で開きました（Ctrl+S で TFS2 保存するまでディスク 0 バイト）。",
];
const T_EXP_NEW_TXT_SAVED_ZIP: L8 = [
    "New .txt atomically saved to the TFS2 ZIP vault (0 plaintext bytes on disk).",
    "Новый .txt атомарно сохранён в TFS2 ZIP-сейф (0 байт на диске).",
    "Neue .txt atomar im TFS2-ZIP-Tresor gespeichert (0 Bytes auf Datenträger).",
    "Nouveau .txt enregistré atomiquement dans le coffre ZIP TFS2 (0 octet sur disque).",
    "Nuevo .txt guardado atómicamente en la bóveda ZIP TFS2 (0 bytes en disco).",
    "Novo .txt salvo atomicamente no cofre ZIP TFS2 (0 bytes no disco).",
    "新 .txt 已原子保存到 TFS2 ZIP 保险库（磁盘 0 字节明文）。",
    "新規 .txt を TFS2 ZIP 保管庫へアトミックに保存しました（ディスク 0 バイト）。",
];
const T_EXP_ZIP_FILE_EXISTS: L8 = [
    "A file with this name already exists in the TFS2 ZIP vault.",
    "Файл с таким именем уже существует в TFS2 ZIP-сейфе.",
    "Eine Datei mit diesem Namen existiert bereits im TFS2-ZIP-Tresor.",
    "Un fichier portant ce nom existe déjà dans le coffre ZIP TFS2.",
    "Ya existe un archivo con ese nombre en la bóveda ZIP TFS2.",
    "Já existe um arquivo com esse nome no cofre ZIP TFS2.",
    "TFS2 ZIP 保险库中已存在同名文件。",
    "TFS2 ZIP 保管庫に同じ名前のファイルが既に存在します。",
];
const T_EXP_NEW_TXT_OPENED_ZIP: L8 = [
    "Opened new .txt in RAM for the TFS2 ZIP vault (Ctrl+S saves atomically).",
    "Открыт новый .txt в RAM для TFS2 ZIP-сейфа (Ctrl+S сохранит атомарно).",
    "Neue .txt im RAM für den TFS2-ZIP-Tresor geöffnet (Strg+S speichert atomar).",
    "Nouveau .txt ouvert en RAM pour le coffre ZIP TFS2 (Ctrl+S enregistre atomiquement).",
    "Nuevo .txt abierto en RAM para la bóveda ZIP TFS2 (Ctrl+S guarda atómicamente).",
    "Novo .txt aberto na RAM para o cofre ZIP TFS2 (Ctrl+S salva atomicamente).",
    "已为 TFS2 ZIP 保险库在内存中打开新 .txt（按 Ctrl+S 原子保存）。",
    "TFS2 ZIP 保管庫用に新規 .txt を RAM で開きました（Ctrl+S でアトミック保存）。",
];

// Workers, import, zip vault, extract, folder/rename/delete/audit
const T_EXP_PICK_ENC_FILES: L8 = [
    "Select files to encrypt into TFS2",
    "Выберите файлы для шифрования в TFS2",
    "Dateien zum Verschlüsseln in TFS2 auswählen",
    "Sélectionner des fichiers à chiffrer en TFS2",
    "Seleccionar archivos para cifrar en TFS2",
    "Selecionar arquivos para criptografar em TFS2",
    "选择要加密为 TFS2 的文件",
    "TFS2 で暗号化するファイルを選択",
];
const T_EXP_WORKER_CRASHED: L8 = [
    "Worker thread terminated unexpectedly without a result.",
    "Рабочий поток завершился аварийно без результата.",
    "Worker-Thread unerwartet ohne Ergebnis beendet.",
    "Le thread de travail s'est arrêté sans résultat.",
    "El hilo de trabajo terminó inesperadamente sin resultado.",
    "A thread de trabalho encerrou inesperadamente sem resultado.",
    "工作线程异常终止且未返回结果。",
    "ワーカースレッドが結果なしで異常終了しました。",
];
const T_EXP_SHRED_CANCELLED: L8 = [
    "File shredding cancelled by user.",
    "Уничтожение файла шреддером отменено пользователем.",
    "Dateischreddern vom Benutzer abgebrochen.",
    "Broyage du fichier annulé par l'utilisateur.",
    "Trituración del archivo cancelada por el usuario.",
    "Trituração do arquivo cancelada pelo usuário.",
    "用户已取消文件粉碎。",
    "ファイルの完全削除をキャンセルしました。",
];
const T_EXP_SHRED_DONE: L8 = [
    "File shredded (CSPRNG + zeros + random MFT rename, bypassing Recycle Bin).",
    "Файл уничтожен шреддером (CSPRNG + нули + MFT-имя, мимо Корзины).",
    "Datei geschreddert (CSPRNG + Nullen + MFT-Name, ohne Papierkorb).",
    "Fichier broyé (CSPRNG + zéros + nom MFT, sans Corbeille).",
    "Archivo triturado (CSPRNG + ceros + nombre MFT, sin Papelera).",
    "Arquivo triturado (CSPRNG + zeros + nome MFT, sem Lixeira).",
    "文件已粉碎销毁（CSPRNG + 零填充 + 随机 MFT 名，不进回收站）。",
    "ファイルを完全削除しました（CSPRNG + ゼロ上書き + MFT改名、ごみ箱なし）。",
];
const T_EXP_DEL_ZIP_CANCELLED: L8 = [
    "Deletion from TFS2 ZIP vault cancelled; archive unchanged.",
    "Удаление из TFS2 ZIP-сейфа отменено пользователем; архив не изменён.",
    "Löschen aus TFS2-ZIP-Tresor abgebrochen; Archiv unverändert.",
    "Suppression du coffre ZIP TFS2 annulée ; archive inchangée.",
    "Eliminación de bóveda ZIP TFS2 cancelada; bóveda sin cambios.",
    "Exclusão do cofre ZIP TFS2 cancelada; cofre inalterado.",
    "已取消从 TFS2 ZIP 保险库删除；压缩包未更改。",
    "TFS2 ZIP 保管庫からの削除をキャンセルしました。アーカイブは変更されていません。",
];
const T_EXP_DEL_ZIP_DONE: L8 = [
    "Entry atomically deleted from TFS2 ZIP vault.",
    "Элемент атомарно удалён из TFS2 ZIP-сейфа.",
    "Eintrag atomar aus dem TFS2-ZIP-Tresor gelöscht.",
    "Entrée supprimée atomiquement du coffre ZIP TFS2.",
    "Elemento eliminado atómicamente de la bóveda ZIP TFS2.",
    "Item excluído atomicamente do cofre ZIP TFS2.",
    "已从 TFS2 ZIP 保险库原子删除该条目。",
    "TFS2 ZIP 保管庫から項目をアトミックに削除しました。",
];
const T_EXP_EXTRACT_CANCELLED: L8 = [
    "File extraction cancelled by user; temporary files removed.",
    "Извлечение файла отменено пользователем; временные файлы удалены.",
    "Entpacken vom Benutzer abgebrochen; temporäre Dateien entfernt.",
    "Extraction annulée par l'utilisateur ; fichiers temporaires supprimés.",
    "Extracción cancelada por el usuario; archivos temporales eliminados.",
    "Extração cancelada pelo usuário; arquivos temporários removidos.",
    "用户已取消文件提取；临时文件已清除。",
    "ファイル抽出をキャンセルしました。一時ファイルは削除されました。",
];
const T_EXP_EXTRACT_ARCH_CANCELLED: L8 = [
    "Archive entry extraction cancelled by user; temporary files removed.",
    "Извлечение файла из архива отменено пользователем; временные файлы удалены.",
    "Entpacken aus dem Archiv abgebrochen; temporäre Dateien entfernt.",
    "Extraction depuis l'archive annulée ; fichiers temporaires supprimés.",
    "Extracción desde el archivo comprimido cancelada; temporales eliminados.",
    "Extração do arquivo compactado cancelada; temporários removidos.",
    "用户已取消从压缩包提取文件；临时文件已清除。",
    "アーカイブからの抽出をキャンセルしました。一時ファイルは削除されました。",
];
const T_EXP_EXTRACT_TFS1_OPTIN: L8 = [
    "Entry uses legacy TFS1 without MAC — confirm opening TFS1 in Explorer first.",
    "Элемент использует устаревший формат TFS1 без MAC — подтвердите открытие TFS1 в Проводнике.",
    "Eintrag nutzt veraltetes TFS1 ohne MAC — bestätigen Sie TFS1 zuerst im Explorer.",
    "L'entrée utilise TFS1 sans MAC — confirmez d'abord l'ouverture TFS1 dans l'Explorateur.",
    "La entrada usa TFS1 sin MAC — confirme primero la apertura TFS1 en el Explorador.",
    "A entrada usa TFS1 sem MAC — confirme primeiro a abertura TFS1 no Explorador.",
    "此条目使用无 MAC 的旧版 TFS1 — 请先在资源管理器中确认打开 TFS1。",
    "MAC なしの旧形式 TFS1 です — 先にエクスプローラーで TFS1 を開くことを許可してください。",
];
const T_EXP_EXTRACT_ZIPCRYPTO_OPTIN: L8 = [
    "Entry uses weak legacy ZipCrypto — confirm reading ZipCrypto first.",
    "Элемент использует устаревший слабый алгоритм ZipCrypto — сначала подтвердите чтение ZipCrypto.",
    "Eintrag nutzt schwaches ZipCrypto — bestätigen Sie ZipCrypto zuerst.",
    "L'entrée utilise ZipCrypto faible — confirmez d'abord la lecture ZipCrypto.",
    "La entrada usa ZipCrypto débil — confirme primero la lectura ZipCrypto.",
    "A entrada usa ZipCrypto fraco — confirme primeiro a leitura ZipCrypto.",
    "此条目使用弱加密 ZipCrypto — 请先确认读取 ZipCrypto。",
    "脆弱な ZipCrypto です — 先に ZipCrypto の読み込みを許可してください。",
];
const T_EXP_IMPORT_CANCELLED: L8 = [
    "File import cancelled by user; original files kept.",
    "Импорт файлов отменён пользователем; исходные файлы сохранены.",
    "Dateiimport abgebrochen; Originaldateien bleiben erhalten.",
    "Importation annulée par l'utilisateur ; fichiers originaux conservés.",
    "Importación cancelada por el usuario; originales conservados.",
    "Importação cancelada pelo usuário; arquivos originais mantidos.",
    "用户已取消导入文件；原文件已保留。",
    "ファイル追加をキャンセルしました。元ファイルは保持されます。",
];
const T_EXP_PACK_CANCELLED: L8 = [
    "ZIP vault creation cancelled by user; original files kept.",
    "Создание ZIP-сейфа отменено пользователем; исходные файлы сохранены.",
    "ZIP-Tresor-Erstellung abgebrochen; Originaldateien bleiben erhalten.",
    "Création du coffre ZIP annulée ; fichiers originaux conservés.",
    "Creación de bóveda ZIP cancelada; archivos originales conservados.",
    "Criação do cofre ZIP cancelada; arquivos originais mantidos.",
    "用户已取消创建 ZIP 保险库；原文件已保留。",
    "ZIP 保管庫の作成をキャンセルしました。元ファイルは保持されます。",
];
const T_EXP_UPDATE_ZIP_CANCELLED: L8 = [
    "TFS2 ZIP vault update cancelled; archive and originals unchanged.",
    "Обновление TFS2 ZIP-сейфа отменено пользователем; архив и исходники не изменены.",
    "TFS2-ZIP-Tresor-Update abgebrochen; Archiv und Originale unverändert.",
    "Mise à jour du coffre ZIP TFS2 annulée ; archive et originaux inchangés.",
    "Actualización de bóveda ZIP TFS2 cancelada; bóveda y originales intactos.",
    "Atualização do cofre ZIP TFS2 cancelada; cofre e originais inalterados.",
    "已取消 TFS2 ZIP 保险库更新；压缩包和原文件均未更改。",
    "TFS2 ZIP 保管庫の更新をキャンセルしました。アーカイブと元ファイルは変更されません。",
];
const T_EXP_ADD_WHERE: L8 = [
    "Adding files is supported in a disk folder or root TFS2 ZIP vault.",
    "Добавление файлов поддерживается в папке на диске или в корневом TFS2 ZIP-сейфе.",
    "Dateien hinzufügen wird im Ordner oder im Stamm-TFS2-ZIP-Tresor unterstützt.",
    "L'ajout de fichiers est pris en charge dans un dossier disque ou un coffre ZIP TFS2 racine.",
    "Añadir archivos se admite en una carpeta de disco o bóveda ZIP TFS2 raíz.",
    "Adicionar arquivos é suportado em pasta de disco ou cofre ZIP TFS2 raiz.",
    "仅支持向磁盘文件夹或根 TFS2 ZIP 保险库添加文件。",
    "ファイル追加はディスクフォルダまたはルート TFS2 ZIP 保管庫でのみ対応しています。",
];
const T_EXP_ADD_REGULAR_ONLY: L8 = [
    "Only regular files can be added to an open ZIP vault (for folders, use \"+ Create -> New .zip.tfs2 vault\").",
    "В открытый ZIP-сейф добавляются обычные файлы (для папок используйте «+ Создать → Новый архив .zip.tfs2»).",
    "Nur reguläre Dateien können zu einem offenen ZIP-Tresor hinzugefügt werden (für Ordner nutzen Sie „+ Erstellen → Neues .zip.tfs2-Archiv“).",
    "Seuls des fichiers réguliers peuvent être ajoutés à un coffre ZIP ouvert (pour les dossiers, utilisez « + Créer → Nouvelle archive .zip.tfs2 »).",
    "Solo se pueden añadir archivos regulares a una bóveda ZIP abierta (para carpetas use «+ Crear → Nueva bóveda .zip.tfs2»).",
    "Apenas arquivos comuns podem ser adicionados a um cofre ZIP aberto (para pastas use \"+ Criar → Novo cofre .zip.tfs2\").",
    "向已打开的 ZIP 保险库仅可添加普通文件（文件夹请使用“+ 新建 → 新建 .zip.tfs2 压缩库”）。",
    "開いている ZIP 保管庫には通常ファイルのみ追加できます（フォルダは「+ 新規作成 → 新規 .zip.tfs2 保管庫」を使用）。",
];
const T_EXP_NAME_CONFLICT: L8 = [
    "Filename conflict: multiple selected files have the same name.",
    "Обнаружен конфликт имён: несколько выбранных файлов имеют одинаковое имя.",
    "Namenskonflikt: Mehrere ausgewählte Dateien tragen denselben Namen.",
    "Conflit de noms : plusieurs fichiers sélectionnés portent le même nom.",
    "Conflicto de nombres: varios archivos seleccionados tienen el mismo nombre.",
    "Conflito de nomes: vários arquivos selecionados têm o mesmo nome.",
    "文件名冲突：多个选中文件具有相同名称。",
    "ファイル名の競合: 選択した複数ファイルの名前が重複しています。",
];
const T_EXP_TITLE_OVERWRITE_ZIP: L8 = [
    "Overwrite files in ZIP vault?",
    "Перезаписать файлы в ZIP-сейфе?",
    "Dateien im ZIP-Tresor überschreiben?",
    "Remplacer les fichiers dans le coffre ZIP ?",
    "¿Sobrescribir archivos en la bóveda ZIP?",
    "Sobrescrever arquivos no cofre ZIP?",
    "覆盖 ZIP 保险库中的文件？",
    "ZIP 保管庫内のファイルを上書きしますか？",
];
const T_EXP_ADD_ZIP_OVERWRITE_CANCELLED: L8 = [
    "Adding to ZIP vault cancelled: overwriting existing entries was not confirmed.",
    "Добавление в ZIP-сейф отменено: перезапись существующих записей не подтверждена.",
    "Hinzufügen zum ZIP-Tresor abgebrochen: Überschreiben nicht bestätigt.",
    "Ajout au coffre ZIP annulé : le remplacement des entrées existantes n'a pas été confirmé.",
    "Adición a la bóveda ZIP cancelada: no se confirmó sobrescribir las entradas existentes.",
    "Adição ao cofre ZIP cancelada: sobrescrita das entradas existentes não confirmada.",
    "已取消添加到 ZIP 保险库：未确认覆盖现有条目。",
    "ZIP 保管庫への追加をキャンセルしました: 既存項目の上書きが確認されませんでした。",
];
const T_EXP_TITLE_SHRED_CONFIRM: L8 = [
    "Confirm source file shredder",
    "Подтверждение шреддера исходников",
    "Quell-Schredder bestätigen",
    "Confirmer le broyage des sources",
    "Confirmar trituración de orígenes",
    "Confirmar trituração dos originais",
    "确认粉碎原文件",
    "元ファイル完全削除の確認",
];
const T_EXP_SHRED_CLAUSE_ADD_ZIP: L8 = [
    "added to the TFS2 ZIP vault and verified via HMAC-SHA256 and ZIP directory",
    "добавлены в TFS2 ZIP-сейф и проверены по HMAC-SHA256 и каталогу ZIP",
    "dem TFS2-ZIP-Tresor hinzugefügt sowie per HMAC-SHA256 und ZIP-Verzeichnis geprüft",
    "ajoutés au coffre ZIP TFS2 et vérifiés par HMAC-SHA256 et répertoire ZIP",
    "añadidos a la bóveda ZIP TFS2 y verificados por HMAC-SHA256 y directorio ZIP",
    "adicionados ao cofre ZIP TFS2 e verificados via HMAC-SHA256 e diretório ZIP",
    "添加到 TFS2 ZIP 保险库并通过 HMAC-SHA256 与 ZIP 目录校验",
    "TFS2 ZIP 保管庫に追加され HMAC-SHA256 と ZIP ディレクトリ検証が完了",
];
const T_EXP_SHRED_CLAUSE_IMPORT: L8 = [
    "encrypted to TFS2 and verified via HMAC-SHA256 on disk",
    "зашифрованы в TFS2 и проверены по HMAC-SHA256 на диске",
    "in TFS2 verschlüsselt und per HMAC-SHA256 auf dem Datenträger geprüft",
    "chiffrés en TFS2 et vérifiés par HMAC-SHA256 sur disque",
    "cifrados en TFS2 y verificados por HMAC-SHA256 en disco",
    "criptografados em TFS2 e verificados via HMAC-SHA256 em disco",
    "加密为 TFS2 并在磁盘上通过 HMAC-SHA256 校验",
    "TFS2 へ暗号化されディスク上で HMAC-SHA256 検証が完了",
];
const T_EXP_SHRED_CLAUSE_PACK: L8 = [
    "packed into the TFS2 ZIP vault and verified via HMAC-SHA256 and ZIP directory",
    "упакованы в TFS2 ZIP-сейф и проверены по HMAC-SHA256 и каталогу ZIP",
    "in den TFS2-ZIP-Tresor gepackt sowie per HMAC-SHA256 und ZIP-Verzeichnis geprüft",
    "empaquetés dans le coffre ZIP TFS2 et vérifiés par HMAC-SHA256 et répertoire ZIP",
    "empaquetados en la bóveda ZIP TFS2 y verificados por HMAC-SHA256 y directorio ZIP",
    "empacotados no cofre ZIP TFS2 e verificados via HMAC-SHA256 e diretório ZIP",
    "打包至 TFS2 ZIP 保险库并通过 HMAC-SHA256 与 ZIP 目录校验",
    "TFS2 ZIP 保管庫へ格納され HMAC-SHA256 と ZIP ディレクトリ検証が完了",
];
const T_EXP_ADD_ZIP_SHRED_CANCELLED: L8 = [
    "Adding to ZIP vault cancelled: deleting original files was not confirmed.",
    "Добавление в ZIP-сейф отменено: удаление исходных файлов не подтверждено.",
    "Hinzufügen zum ZIP-Tresor abgebrochen: Löschen der Originale nicht bestätigt.",
    "Ajout au coffre ZIP annulé : la suppression des originaux n'a pas été confirmée.",
    "Adición a la bóveda ZIP cancelada: no se confirmó eliminar los originales.",
    "Adição ao cofre ZIP cancelada: exclusão dos originais não confirmada.",
    "已取消添加到 ZIP 保险库：未确认删除原文件。",
    "ZIP 保管庫への追加をキャンセルしました: 元ファイルの削除が確認されませんでした。",
];
const T_EXP_BUSY_UPDATE_ZIP: L8 = [
    "Atomically updating TFS2 ZIP vault...",
    "Идёт атомарное обновление TFS2 ZIP-сейфа...",
    "TFS2-ZIP-Tresor wird atomar aktualisiert...",
    "Mise à jour atomique du coffre ZIP TFS2...",
    "Actualizando bóveda ZIP TFS2 atómicamente...",
    "Atualizando cofre ZIP TFS2 atomicamente...",
    "正在原子更新 TFS2 ZIP 保险库...",
    "TFS2 ZIP 保管庫をアトミックに更新中...",
];
const T_EXP_IMPORT_SHRED_CANCELLED: L8 = [
    "File import cancelled: deleting original files was not confirmed.",
    "Импорт файлов отменён: удаление исходных файлов не подтверждено.",
    "Dateiimport abgebrochen: Löschen der Originaldateien nicht bestätigt.",
    "Importation annulée : la suppression des originaux n'a pas été confirmée.",
    "Importación cancelada: no se confirmó la eliminación de los originales.",
    "Importação cancelada: exclusão dos originais não confirmada.",
    "已取消导入文件：未确认删除原文件。",
    "ファイル追加をキャンセルしました: 元ファイルの削除が確認されませんでした。",
];
const T_EXP_TITLE_OVERWRITE_FILE: L8 = [
    "Overwrite existing file?",
    "Перезаписать существующий файл?",
    "Vorhandene Datei überschreiben?",
    "Remplacer le fichier existant ?",
    "¿Sobrescribir archivo existente?",
    "Sobrescrever arquivo existente?",
    "覆盖现有文件？",
    "既存ファイルを上書きしますか？",
];
const T_EXP_NO_SESSION_PW_ADD: L8 = [
    "No active TFS2 password in session to encrypt the added files.",
    "Нет активного пароля TFS2 в сессии для шифрования добавляемых файлов.",
    "Kein aktives TFS2-Passwort in der Sitzung zum Verschlüsseln der Dateien.",
    "Aucun mot de passe TFS2 actif en session pour chiffrer les fichiers ajoutés.",
    "No hay contraseña TFS2 activa en la sesión para cifrar los archivos añadidos.",
    "Nenhuma senha TFS2 ativa na sessão para criptografar os arquivos adicionados.",
    "会话中没有活动的 TFS2 密码可用于加密添加的文件。",
    "追加ファイルを暗号化するための有効な TFS2 パスワードがセッションにありません。",
];
const T_EXP_IMPORT_OVERWRITE_CANCELLED: L8 = [
    "File import cancelled: overwriting existing files was not confirmed.",
    "Импорт файлов отменён: перезапись существующих файлов не подтверждена.",
    "Dateiimport abgebrochen: Überschreiben bestehender Dateien nicht bestätigt.",
    "Importation annulée : le remplacement des fichiers existants n'a pas été confirmé.",
    "Importación cancelada: no se confirmó la sobrescritura de archivos existentes.",
    "Importação cancelada: sobrescrita dos arquivos existentes não confirmada.",
    "已取消导入文件：未确认覆盖现有文件。",
    "ファイル追加をキャンセルしました: 既存ファイルの上書きが確認されませんでした。",
];
const T_EXP_BUSY_IMPORT: L8 = [
    "Encrypting and verifying files to TFS2...",
    "Идёт шифрование и проверка файлов в TFS2...",
    "Dateien werden in TFS2 verschlüsselt und geprüft...",
    "Chiffrement et vérification des fichiers en TFS2...",
    "Cifrando y verificando archivos en TFS2...",
    "Criptografando e verificando arquivos em TFS2...",
    "正在加密并校验 TFS2 文件...",
    "ファイルを TFS2 へ暗号化・検証中...",
];
const T_EXP_PACK_DISK_ONLY: L8 = [
    "Creating a new ZIP vault is available in a disk folder (go up out of the archive).",
    "Создание нового ZIP-сейфа доступно в папке на диске (поднимитесь из архива).",
    "Ein neuer ZIP-Tresor kann nur in einem Ordner auf dem Datenträger erstellt werden.",
    "La création d'un coffre ZIP est disponible dans un dossier disque (remontez hors de l'archive).",
    "Crear una nueva bóveda ZIP solo está disponible en una carpeta de disco (salga del archivo comprimido).",
    "Criar um novo cofre ZIP está disponível apenas em pasta de disco (saia do arquivo compactado).",
    "仅可在磁盘文件夹中新建 ZIP 保险库（请先退出当前压缩包）。",
    "新規 ZIP 保管庫はディスクフォルダでのみ作成できます（アーカイブから上へ戻ってください）。",
];
const T_EXP_PICK_PACK_FILES: L8 = [
    "Select files to create a TFS2 ZIP vault",
    "Выберите файлы для создания ZIP-сейфа (TFS2)",
    "Dateien für neuen TFS2-ZIP-Tresor auswählen",
    "Sélectionner des fichiers pour le coffre ZIP (TFS2)",
    "Seleccionar archivos para crear bóveda ZIP (TFS2)",
    "Selecionar arquivos para criar cofre ZIP (TFS2)",
    "选择要打包为 TFS2 ZIP 保险库的文件",
    "TFS2 ZIP 保管庫を作成するファイルを選択",
];
const T_EXP_PACK_TITLE: L8 = [
    "Create encrypted ZIP vault (TFS2)",
    "Создать зашифрованный ZIP-сейф (TFS2)",
    "Verschlüsselten ZIP-Tresor (TFS2) erstellen",
    "Créer un coffre ZIP chiffré (TFS2)",
    "Crear bóveda ZIP cifrada (TFS2)",
    "Criar cofre ZIP criptografado (TFS2)",
    "创建加密 ZIP 保险库 (TFS2)",
    "暗号化 ZIP 保管庫の作成 (TFS2)",
];
const T_EXP_PACK_HINT: L8 = [
    "New vault name (e.g. backup.zip.tfs2) — 0 bytes of temporary .zip on disk",
    "Имя нового сейфа (например: backup.zip.tfs2) — 0 байт временного .zip на диске",
    "Name des neuen Tresors (z. B. backup.zip.tfs2) — 0 Bytes temporäre .zip-Daten auf Datenträger",
    "Nom du coffre (ex. backup.zip.tfs2) — 0 octet de .zip temporaire sur disque",
    "Nombre de la bóveda (ej. backup.zip.tfs2) — 0 bytes de .zip temporal en disco",
    "Nome do cofre (ex.: backup.zip.tfs2) — 0 bytes de .zip temporário no disco",
    "新保险库名称（例如 backup.zip.tfs2）— 磁盘 0 字节临时 .zip",
    "保管庫名（例: backup.zip.tfs2）— ディスクへの一時 .zip 書き込み 0 バイト",
];
const T_EXP_TITLE_OVERWRITE_VAULT: L8 = [
    "Overwrite ZIP vault?",
    "Перезаписать ZIP-сейф?",
    "ZIP-Tresor überschreiben?",
    "Remplacer le coffre ZIP ?",
    "¿Sobrescribir bóveda ZIP?",
    "Sobrescrever cofre ZIP?",
    "覆盖 ZIP 保险库？",
    "ZIP 保管庫を上書きしますか？",
];
const T_EXP_PACK_SHRED_CANCELLED: L8 = [
    "ZIP vault creation cancelled: deleting original files was not confirmed.",
    "Создание ZIP-сейфа отменено: удаление исходных файлов не подтверждено.",
    "ZIP-Tresor-Erstellung abgebrochen: Löschen der Originale nicht bestätigt.",
    "Création du coffre ZIP annulée : la suppression des originaux n'a pas été confirmée.",
    "Creación de bóveda ZIP cancelada: no se confirmó eliminar los originales.",
    "Criação do cofre ZIP cancelada: exclusão dos originais não confirmada.",
    "已取消创建 ZIP 保险库：未确认删除原文件。",
    "ZIP 保管庫の作成をキャンセルしました: 元ファイル削除が確認されませんでした。",
];
const T_EXP_NO_SESSION_PW_PACK: L8 = [
    "No active TFS2 password in session to create the ZIP vault.",
    "Нет активного пароля TFS2 в сессии для создания ZIP-сейфа.",
    "Kein aktives TFS2-Passwort in der Sitzung für den ZIP-Tresor.",
    "Aucun mot de passe TFS2 actif en session pour créer le coffre ZIP.",
    "No hay contraseña TFS2 activa en la sesión para crear la bóveda ZIP.",
    "Nenhuma senha TFS2 ativa na sessão para criar o cofre ZIP.",
    "会话中没有活动的 TFS2 密码可用于创建 ZIP 保险库。",
    "ZIP 保管庫を作成するための有効な TFS2 パスワードがセッションにありません。",
];
const T_EXP_PACK_DISK_ONLY_SHORT: L8 = [
    "Creating a new ZIP vault is available only in a disk folder.",
    "Создание нового ZIP-сейфа доступно только в папке на диске.",
    "Ein neuer ZIP-Tresor kann nur in einem Ordner auf dem Datenträger erstellt werden.",
    "La création d'un nouveau coffre ZIP est disponible uniquement dans un dossier disque.",
    "La creación de una nueva bóveda ZIP solo está disponible en una carpeta de disco.",
    "A criação de um novo cofre ZIP está disponível apenas em uma pasta de disco.",
    "仅可在磁盘文件夹中创建新的 ZIP 保险库。",
    "新規 ZIP 保管庫はディスクフォルダでのみ作成できます。",
];
const T_EXP_BUSY_PACK: L8 = [
    "Packing and verifying TFS2 ZIP vault...",
    "Идёт упаковка и проверка ZIP-сейфа (TFS2)...",
    "TFS2-ZIP-Tresor wird gepackt und geprüft...",
    "Empaquetage et vérification du coffre ZIP (TFS2)...",
    "Empaquetando y verificando bóveda ZIP (TFS2)...",
    "Empacotando e verificando cofre ZIP (TFS2)...",
    "正在打包并校验 TFS2 ZIP 保险库...",
    "TFS2 ZIP 保管庫を格納・検証中...",
];
const T_EXP_EXTRACT_SELECT_PROMPT: L8 = [
    "Select a file inside an archive or an encrypted file on disk to extract.",
    "Выберите файл внутри архива или зашифрованный файл на диске для извлечения.",
    "Wählen Sie eine Datei im Archiv oder eine verschlüsselte Datei zum Entpacken.",
    "Sélectionnez un fichier dans une archive ou un fichier chiffré sur disque à extraire.",
    "Seleccione un archivo dentro de un contenedor o un archivo cifrado en disco para extraer.",
    "Selecione um arquivo dentro de um contêiner ou um arquivo criptografado no disco para extrair.",
    "请选择压缩包内的文件或磁盘上的加密文件进行提取。",
    "抽出するにはアーカイブ内のファイルまたはディスク上の暗号化ファイルを選択してください。",
];
const T_EXP_EXTRACT_TITLE: L8 = [
    "Extract plaintext file to disk",
    "Извлечение открытого файла на диск",
    "Klartext-Datei auf Datenträger entpacken",
    "Extraire le fichier en clair sur disque",
    "Extraer archivo en claro al disco",
    "Extrair arquivo em claro para o disco",
    "提取明文文件到磁盘",
    "平文ファイルをディスクへ抽出",
];
const T_EXP_EXTRACT_CONFIRM_PICK: L8 = [
    "The selected file will be saved to disk in decrypted (plaintext) form. Choose destination path?",
    "Выбранный файл будет сохранён на диск в расшифрованном (открытом) виде. Выбрать путь сохранения?",
    "Die ausgewählte Datei wird entschlüsselt (im Klartext) auf dem Datenträger gespeichert. Speicherort wählen?",
    "Le fichier sélectionné sera enregistré sur disque en clair (déchiffré). Choisir la destination ?",
    "El archivo seleccionado se guardará en disco descifrado (en claro). ¿Elegir ruta de destino?",
    "O arquivo selecionado será salvo no disco descriptografado (em claro). Escolher caminho de destino?",
    "所选文件将以解密后的明文形式保存到磁盘。是否选择保存路径？",
    "選択したファイルは復号された平文としてディスクに保存されます。保存先を選択しますか？",
];
const T_EXP_PICK_EXTRACT_SAVE: L8 = [
    "Extract selected file to disk (plaintext)",
    "Извлечь выбранный файл на диск (открытый вид)",
    "Ausgewählte Datei auf Datenträger entpacken (Klartext)",
    "Extraire le fichier sélectionné sur disque (en clair)",
    "Extraer archivo seleccionado al disco (en claro)",
    "Extrair arquivo selecionado para o disco (em claro)",
    "提取所选文件到磁盘（明文）",
    "選択したファイルをディスクへ抽出（平文）",
];
const T_EXP_DEST_NOT_DIR_OR_LINK: L8 = [
    "Destination path cannot be a folder or symbolic link.",
    "Целевой путь не может быть папкой или символической ссылкой.",
    "Zielpfad darf kein Ordner und kein symbolischer Link sein.",
    "Le chemin de destination ne peut pas être un dossier ni un lien symbolique.",
    "La ruta de destino no puede ser una carpeta ni un enlace simbólico.",
    "O caminho de destino não pode ser uma pasta nem um link simbólico.",
    "目标路径不能是文件夹或符号链接。",
    "保存先パスにフォルダやシンボリックリンクは指定できません。",
];
const T_EXP_EXTRACT_OVERWRITE_MSG: L8 = [
    "Destination file already exists. Extract and overwrite it in plaintext (unencrypted) form?",
    "Файл назначения уже существует. Извлечь и перезаписать его в открытом (незашифрованном) виде?",
    "Zieldatei existiert bereits. Im Klartext (unverschlüsselt) entpacken und überschreiben?",
    "Le fichier cible existe déjà. Extraire et remplacer en clair (non chiffré) ?",
    "El archivo de destino ya existe. ¿Extraerlo y sobrescribirlo en claro (sin cifrar)?",
    "O arquivo de destino já existe. Extrair e sobrescrever em claro (sem criptografia)?",
    "目标文件已存在。是否以明文（未加密）形式提取并覆盖它？",
    "保存先ファイルは既に存在します。平文（非暗号）で抽出して上書きしますか？",
];
const T_EXP_EXTRACT_ATOMIC_MSG: L8 = [
    "The selected file will be saved to disk in decrypted form (atomically). Continue?",
    "Выбранный файл будет сохранён на диск в расшифрованном виде (атомарно). Продолжить?",
    "Die ausgewählte Datei wird entschlüsselt (atomar) auf dem Datenträger gespeichert. Fortfahren?",
    "Le fichier sélectionné sera enregistré déchiffré sur disque (atomiquement). Continuer ?",
    "El archivo seleccionado se guardará descifrado en disco (atómicamente). ¿Continuar?",
    "O arquivo selecionado será salvo descriptografado no disco (atomicamente). Continuar?",
    "所选文件将以解密形式原子保存到磁盘。是否继续？",
    "選択したファイルを復号してディスクへアトミックに保存します。続行しますか？",
];
const T_EXP_EXTRACT_SELECT_SHORT: L8 = [
    "Select a file inside an archive or an encrypted file on disk.",
    "Выберите файл внутри архива или зашифрованный файл на диске.",
    "Wählen Sie eine Datei im Archiv oder eine verschlüsselte Datei auf dem Datenträger.",
    "Sélectionnez un fichier dans une archive ou un fichier chiffré sur disque.",
    "Seleccione un archivo dentro de un contenedor o un archivo cifrado en disco.",
    "Selecione um arquivo dentro de um contêiner ou um arquivo criptografado no disco.",
    "请选择压缩包内的文件或磁盘上的加密文件。",
    "アーカイブ内のファイルまたはディスク上の暗号化ファイルを選択してください。",
];
const T_EXP_BUSY_EXTRACT_ARCH: L8 = [
    "Atomically extracting file from archive...",
    "Идёт атомарное извлечение файла из архива...",
    "Datei wird atomar aus dem Archiv entpackt...",
    "Extraction atomique du fichier depuis l'archive...",
    "Extrayendo archivo del contenedor atómicamente...",
    "Extraindo arquivo do contêiner atomicamente...",
    "正在从压缩包原子提取文件...",
    "アーカイブからファイルをアトミックに抽出中...",
];
const T_EXP_BUSY_DECRYPT_DISK: L8 = [
    "Atomically decrypting file to disk...",
    "Идёт атомарная расшифровка файла на диск...",
    "Datei wird atomar auf den Datenträger entschlüsselt...",
    "Déchiffrement atomique du fichier sur disque...",
    "Descifrando archivo al disco atómicamente...",
    "Descriptografando arquivo para o disco atomicamente...",
    "正在原子解密文件到磁盘...",
    "ファイルをディスクへアトミックに復号中...",
];
const T_EXP_NO_PW_SOS_TFS1: L8 = [
    "No matching password for the SendOtherSocials TFS1 container.",
    "Нет подходящего пароля для контейнера SendOtherSocials TFS1.",
    "Kein passendes Passwort für den SendOtherSocials-TFS1-Container.",
    "Aucun mot de passe correspondant pour le conteneur SendOtherSocials TFS1.",
    "No hay contraseña válida para el contenedor SendOtherSocials TFS1.",
    "Nenhuma senha correspondente para o contêiner SendOtherSocials TFS1.",
    "没有匹配 SendOtherSocials TFS1 容器的密码。",
    "SendOtherSocials TFS1 コンテナに一致するパスワードがありません。",
];
const T_EXP_NO_PW_SESSION_DECRYPT: L8 = [
    "No matching password in session to decrypt the file.",
    "Нет подходящего пароля в сессии для расшифровки файла.",
    "Kein passendes Passwort in der Sitzung zum Entschlüsseln der Datei.",
    "Aucun mot de passe correspondant en session pour déchiffrer le fichier.",
    "No hay contraseña válida en la sesión para descifrar el archivo.",
    "Nenhuma senha correspondente na sessão para descriptografar o arquivo.",
    "会话中没有匹配的密码可解密此文件。",
    "ファイルを復号できるパスワードがセッション内にありません。",
];
const T_EXP_UNLOCK_SSBK_SHORT: L8 = [
    "Unlock the .ssbk key vault in the SendOtherSocials Companion window.",
    "Разблокируйте хранилище ключей .ssbk в окне «Компаньон SOS».",
    "Entsperren Sie den .ssbk-Schlüsseltresor im SendOtherSocials-Begleiter.",
    "Déverrouillez le coffre .ssbk dans la fenêtre Compagnon SendOtherSocials.",
    "Desbloquee la bóveda .ssbk en la ventana Asistente SendOtherSocials.",
    "Desbloqueie o cofre .ssbk na janela Parceiro SendOtherSocials.",
    "请在“SendOtherSocials 电脑助手”窗口中解锁 .ssbk 密钥库。",
    "SendOtherSocials PC連携ウィンドウで .ssbk キーストアを復号してください。",
];
const T_EXP_NO_KEY_AGE: L8 = [
    "No matching password or X25519 identity for the .age file.",
    "Нет подходящего пароля или ключа X25519 для файла .age.",
    "Kein passendes Passwort und kein passender X25519-Schlüssel für die .age-Datei.",
    "Aucun mot de passe ni aucune clé X25519 correspondant pour le fichier .age.",
    "No hay contraseña ni clave X25519 válida para el archivo .age.",
    "Nenhuma senha ou chave X25519 correspondente para o arquivo .age.",
    "没有匹配该 .age 文件的密码或 X25519 密钥。",
    ".age ファイルに一致するパスワードまたは X25519 鍵がありません。",
];
const T_EXP_MKDIR_DISK_ONLY: L8 = [
    "Creating empty folders is supported in a disk folder.",
    "Создание пустых папок поддерживается в папке на диске.",
    "Leere Ordner können nur auf dem Datenträger erstellt werden.",
    "La création de dossiers vides est prise en charge dans un dossier disque.",
    "La creación de carpetas vacías se admite en una carpeta de disco.",
    "A criação de pastas vazias é suportada em uma pasta de disco.",
    "仅支持在磁盘文件夹中创建空文件夹。",
    "空フォルダの作成はディスクフォルダでのみ対応しています。",
];
const T_EXP_MKDIR_TITLE: L8 = [
    "Create new folder",
    "Создать новую папку",
    "Neuen Ordner erstellen",
    "Créer un nouveau dossier",
    "Crear nueva carpeta",
    "Criar nova pasta",
    "创建新文件夹",
    "新しいフォルダを作成",
];
const T_EXP_MKDIR_HINT: L8 = [
    "Enter a safe folder name (no Windows path separators)",
    "Введите безопасное имя папки (без разделителей пути Windows)",
    "Sicheren Ordnernamen eingeben (ohne Windows-Pfadtrennzeichen)",
    "Saisissez un nom de dossier sûr (sans séparateurs Windows)",
    "Introduzca un nombre de carpeta seguro (sin separadores de ruta)",
    "Digite um nome de pasta seguro (sem separadores de caminho)",
    "输入安全的文件夹名称（不含 Windows 路径分隔符）",
    "安全なフォルダ名を入力してください（パス区切り文字不可）",
];
const T_EXP_MKDIR_DISK_ONLY2: L8 = [
    "Creating empty folders is supported only on disk.",
    "Создание пустых папок поддерживается только на диске.",
    "Leere Ordner können nur auf dem Datenträger erstellt werden.",
    "La création de dossiers vides est prise en charge uniquement sur disque.",
    "La creación de carpetas vacías solo se admite en disco.",
    "A criação de pastas vazias é suportada apenas no disco.",
    "仅支持在磁盘上创建空文件夹。",
    "空フォルダの作成はディスク上でのみ利用できます。",
];
const T_EXP_ITEM_EXISTS: L8 = [
    "A file or folder with this name already exists.",
    "Файл или папка с таким именем уже существует.",
    "Eine Datei oder ein Ordner mit diesem Namen existiert bereits.",
    "Un fichier ou dossier portant ce nom existe déjà.",
    "Ya existe un archivo o carpeta con ese nombre.",
    "Já existe um arquivo ou pasta com esse nome.",
    "已存在同名文件或文件夹。",
    "同じ名前のファイルまたはフォルダが既に存在します。",
];
const T_EXP_FOLDER_CREATED: L8 = [
    "New folder created.",
    "Новая папка создана.",
    "Neuer Ordner erstellt.",
    "Nouveau dossier créé.",
    "Nueva carpeta creada.",
    "Nova pasta criada.",
    "新文件夹已创建。",
    "新しいフォルダを作成しました。",
];
const T_EXP_RENAME_TITLE: L8 = [
    "Rename item",
    "Переименовать объект",
    "Objekt umbenennen",
    "Renommer l'élément",
    "Renombrar elemento",
    "Renomear item",
    "重命名对象",
    "名前の変更",
];
const T_EXP_RENAME_HINT: L8 = [
    "Enter a new safe name (without paths)",
    "Введите новое безопасное имя (без путей)",
    "Neuen sicheren Namen eingeben (ohne Pfade)",
    "Saisissez un nouveau nom sûr (sans chemin)",
    "Introduzca un nuevo nombre seguro (sin rutas)",
    "Digite um novo nome seguro (sem caminhos)",
    "输入新的安全名称（不含路径）",
    "新しい安全な名前を入力してください（パス不可）",
];
const T_EXP_SRC_NOT_FOUND: L8 = [
    "Source item was not found.",
    "Исходный объект не найден.",
    "Quellobjekt nicht gefunden.",
    "Élément source introuvable.",
    "No se encontró el elemento de origen.",
    "Item de origem não encontrado.",
    "未找到源对象。",
    "元の項目が見つかりません。",
];
const T_EXP_RENAME_SYMLINK_DENIED: L8 = [
    "Renaming symbolic links and junctions is forbidden.",
    "Переименование символических ссылок и точек соединения запрещено.",
    "Umbenennen von symbolischen Links und Junctions ist verboten.",
    "Le renommage de liens symboliques et jonctions est interdit.",
    "Está prohibido renombrar enlaces simbólicos y puntos de unión.",
    "Renomear links simbólicos e junções é proibido.",
    "禁止重命名符号链接和联接点。",
    "シンボリックリンクやジャンクションの名前変更は禁止されています。",
];
const T_EXP_RENAMED_OK: L8 = [
    "Item renamed.",
    "Объект переименован.",
    "Objekt umbenannt.",
    "Élément renommé.",
    "Elemento renombrado.",
    "Item renomeado.",
    "对象已重命名。",
    "名前を変更しました。",
];
const T_EXP_DEL_SYMLINK_DENIED: L8 = [
    "Deleting symbolic links and junctions is forbidden.",
    "Удаление символических ссылок и точек соединения запрещено.",
    "Löschen von symbolischen Links und Junctions ist verboten.",
    "La suppression de liens symboliques et jonctions est interdite.",
    "Está prohibido eliminar enlaces simbólicos y puntos de unión.",
    "Excluir links simbólicos e junções é proibido.",
    "禁止删除符号链接和联接点。",
    "シンボリックリンクやジャンクションの削除は禁止されています。",
];
const T_EXP_DEL_ARCH_ROOT_ONLY: L8 = [
    "Deleting inside an archive is supported only for a root TFS2 ZIP vault.",
    "Удаление внутри архива поддерживается только для корневого TFS2 ZIP-сейфа.",
    "Löschen in Archiven wird nur im Stamm-TFS2-ZIP-Tresor unterstützt.",
    "La suppression dans une archive n'est prise en charge que pour un coffre ZIP TFS2 racine.",
    "Eliminar dentro de un archivo comprimido solo se admite en una bóveda ZIP TFS2 raíz.",
    "Excluir dentro de um arquivo compactado é suportado apenas em um cofre ZIP TFS2 raiz.",
    "仅支持在根 TFS2 ZIP 保险库内删除条目。",
    "アーカイブ内の削除はルート TFS2 ZIP 保管庫でのみ対応しています。",
];
const T_EXP_FILE_DELETED: L8 = [
    "File deleted.",
    "Файл удалён.",
    "Datei gelöscht.",
    "Fichier supprimé.",
    "Archivo eliminado.",
    "Arquivo excluído.",
    "文件已删除。",
    "ファイルを削除しました。",
];
const T_EXP_EMPTY_DIR_DELETED: L8 = [
    "Empty folder deleted.",
    "Пустая папка удалена.",
    "Leerer Ordner gelöscht.",
    "Dossier vide supprimé.",
    "Carpeta vacía eliminada.",
    "Pasta vazia excluída.",
    "空文件夹已删除。",
    "空フォルダを削除しました。",
];
const T_EXP_DEL_DIR_FAILED: L8 = [
    "Failed to delete folder (for safety, only empty folders can be deleted).",
    "Не удалось удалить папку (для безопасности удаляются только пустые папки).",
    "Ordner konnte nicht gelöscht werden (aus Sicherheitsgründen nur leere Ordner).",
    "Impossible de supprimer le dossier (par sécurité, seuls les dossiers vides sont supprimés).",
    "No se pudo eliminar la carpeta (por seguridad, solo se eliminan carpetas vacías).",
    "Falha ao excluir pasta (por segurança, apenas pastas vazias são excluídas).",
    "无法删除文件夹（为安全起见，仅允许删除空文件夹）。",
    "フォルダを削除できませんでした（安全のため空フォルダのみ削除できます）。",
];
const T_EXP_BUSY_SHRED: L8 = [
    "Shredding file (CSPRNG + zeros + MFT rename)...",
    "Идёт уничтожение файла шреддером (CSPRNG + нули + MFT)...",
    "Datei wird geschreddert (CSPRNG + Nullen + MFT)...",
    "Broyage du fichier (CSPRNG + zéros + MFT)...",
    "Triturando archivo (CSPRNG + ceros + MFT)...",
    "Triturando arquivo (CSPRNG + zeros + MFT)...",
    "正在粉碎文件（CSPRNG + 零填充 + MFT 重命名）...",
    "ファイルを完全削除中（CSPRNG + ゼロ上書き + MFT改名）...",
];
const T_EXP_BUSY_DEL_ZIP: L8 = [
    "Atomically deleting entry from TFS2 ZIP vault...",
    "Идёт атомарное удаление элемента из TFS2 ZIP-сейфа...",
    "Eintrag wird atomar aus dem TFS2-ZIP-Tresor gelöscht...",
    "Suppression atomique de l'entrée du coffre ZIP TFS2...",
    "Eliminando entrada de la bóveda ZIP TFS2 atómicamente...",
    "Excluindo item do cofre ZIP TFS2 atomicamente...",
    "正在从 TFS2 ZIP 保险库原子删除条目...",
    "TFS2 ZIP 保管庫から項目をアトミックに削除中...",
];
const T_EXP_AUDIT_CANCELLED: L8 = [
    "Background integrity audit cancelled.",
    "Фоновая проверка целостности отменена.",
    "Integritätsprüfung im Hintergrund abgebrochen.",
    "Vérification d'intégrité en arrière-plan annulée.",
    "Auditoría de integridad en segundo plano cancelada.",
    "Auditoria de integridade em segundo plano cancelada.",
    "已取消后台完整性校验。",
    "バックグラウンド整合性監査をキャンセルしました。",
];
const T_EXP_AUDIT_RUNNING: L8 = [
    "Running background integrity audit (MAC/AEAD/CRC, 0 disk writes)...",
    "Идёт фоновая проверка целостности (MAC/AEAD/CRC, 0 байт записи на диск)...",
    "Integritätsprüfung läuft im Hintergrund (MAC/AEAD/CRC, 0 Schreibvorgänge)...",
    "Vérification d'intégrité en cours (MAC/AEAD/CRC, 0 écriture disque)...",
    "Ejecutando auditoría de integridad (MAC/AEAD/CRC, 0 escrituras en disco)...",
    "Executando auditoria de integridade (MAC/AEAD/CRC, 0 gravações em disco)...",
    "正在后台执行完整性校验（MAC/AEAD/CRC，磁盘 0 字节写入）...",
    "バックグラウンド整合性監査を実行中（MAC/AEAD/CRC、ディスク書き込み 0 バイト）...",
];

// PasswordPromptOverlay static texts
const T_PWP_TITLE: L8 = [
    "Secure password entry (VirtualLock RAM)",
    "Защищённый ввод пароля (VirtualLock RAM)",
    "Sichere Passworteingabe (VirtualLock RAM)",
    "Saisie sécurisée du mot de passe (RAM VirtualLock)",
    "Entrada segura de contraseña (RAM VirtualLock)",
    "Entrada segura de senha (RAM VirtualLock)",
    "安全密码输入（VirtualLock RAM）",
    "安全なパスワード入力（VirtualLock RAM）",
];
const T_PWP_REM_ON: L8 = [
    "[✓] Remember in session keyring (VirtualLock) — Ctrl+Space",
    "[✓] Запомнить в связке ключей сессии (VirtualLock) — Ctrl+Пробел",
    "[✓] Im Sitzungs-Schlüsselbund merken (VirtualLock) — Strg+Leertaste",
    "[✓] Mémoriser dans le trousseau de session (VirtualLock) — Ctrl+Espace",
    "[✓] Recordar en el llavero de sesión (VirtualLock) — Ctrl+Espacio",
    "[✓] Lembrar no chaveiro da sessão (VirtualLock) — Ctrl+Espaço",
    "[✓] 在会话密钥环中记住（VirtualLock）— Ctrl+空格",
    "[✓] セッションキーリングに記憶（VirtualLock）— Ctrl+Space",
];
const T_PWP_REM_OFF: L8 = [
    "[ ] Do not save in session keyring — Ctrl+Space",
    "[ ] Не сохранять в связке ключей сессии — Ctrl+Пробел",
    "[ ] Nicht im Sitzungs-Schlüsselbund speichern — Strg+Leertaste",
    "[ ] Ne pas mémoriser dans le trousseau de session — Ctrl+Espace",
    "[ ] No guardar en el llavero de sesión — Ctrl+Espacio",
    "[ ] Não salvar no chaveiro da sessão — Ctrl+Espaço",
    "[ ] 不保存到会话密钥环 — Ctrl+空格",
    "[ ] セッションキーリングに保存しない — Ctrl+Space",
];
const T_PWP_HINT: L8 = [
    "Enter — confirm • Esc — cancel • 0 Win32 EDIT",
    "Enter — подтвердить • Esc — отмена • 0 Win32 EDIT",
    "Enter — bestätigen • Esc — abbrechen • 0 Win32 EDIT",
    "Entrée — confirmer • Échap — annuler • 0 Win32 EDIT",
    "Enter — confirmar • Esc — cancelar • 0 Win32 EDIT",
    "Enter — confirmar • Esc — cancelar • 0 Win32 EDIT",
    "Enter — 确认 • Esc — 取消 • 0 Win32 EDIT",
    "Enter — 確定 • Esc — キャンセル • 0 Win32 EDIT",
];

#[must_use]
pub const fn exp_wda_failed(lang: Lang) -> &'static str {
    pick(lang, T_EXP_WDA_FAILED)
}
#[must_use]
pub const fn exp_locked_banner(lang: Lang) -> &'static str {
    pick(lang, T_EXP_LOCKED_BANNER)
}
#[must_use]
pub const fn exp_idle_banner(lang: Lang) -> &'static str {
    pick(lang, T_EXP_IDLE_BANNER)
}
#[must_use]
pub const fn exp_err_create(lang: Lang) -> &'static str {
    pick(lang, T_EXP_ERR_CREATE)
}
#[must_use]
pub const fn exp_shred_status(enabled: bool, lang: Lang) -> &'static str {
    if enabled {
        pick(lang, T_EXP_SHRED_ON)
    } else {
        pick(lang, T_EXP_SHRED_OFF)
    }
}
#[must_use]
pub const fn exp_rename_disk_only(lang: Lang) -> &'static str {
    pick(lang, T_EXP_RENAME_DISK_ONLY)
}
#[must_use]
pub const fn exp_tfs1_optin_title(lang: Lang) -> &'static str {
    pick(lang, T_EXP_TFS1_OPTIN_TITLE)
}
#[must_use]
pub const fn exp_tfs1_optin_msg(lang: Lang) -> &'static str {
    pick(lang, T_EXP_TFS1_OPTIN_MSG)
}
#[must_use]
pub const fn exp_tfs1_cancelled(lang: Lang) -> &'static str {
    pick(lang, T_EXP_TFS1_CANCELLED)
}
#[must_use]
pub const fn exp_zipcrypto_title(lang: Lang) -> &'static str {
    pick(lang, T_EXP_ZIPCRYPTO_TITLE)
}
#[must_use]
pub const fn exp_zipcrypto_msg(lang: Lang) -> &'static str {
    pick(lang, T_EXP_ZIPCRYPTO_MSG)
}
#[must_use]
pub const fn exp_zipcrypto_cancelled(lang: Lang) -> &'static str {
    pick(lang, T_EXP_ZIPCRYPTO_CANCELLED)
}
#[must_use]
pub const fn exp_arch_opened(lang: Lang) -> &'static str {
    pick(lang, T_EXP_ARCH_OPENED)
}
#[must_use]
pub const fn exp_nested_arch_opened(encrypted: bool, lang: Lang) -> &'static str {
    if encrypted {
        pick(lang, T_EXP_NESTED_ENC_ARCH_OPENED)
    } else {
        pick(lang, T_EXP_NESTED_ARCH_OPENED)
    }
}
#[must_use]
pub const fn exp_cb_item_not_found(lang: Lang) -> &'static str {
    pick(lang, T_EXP_CB_ITEM_NOT_FOUND)
}
#[must_use]
pub const fn exp_cb_win_closed(lang: Lang) -> &'static str {
    pick(lang, T_EXP_CB_WIN_CLOSED)
}
#[must_use]
pub const fn exp_cb_busy_switch(lang: Lang) -> &'static str {
    pick(lang, T_EXP_CB_BUSY_SWITCH)
}
#[must_use]
pub const fn exp_cb_item_gone(lang: Lang) -> &'static str {
    pick(lang, T_EXP_CB_ITEM_GONE)
}
#[must_use]
pub const fn exp_cb_tfs1_from_exp(lang: Lang) -> &'static str {
    pick(lang, T_EXP_CB_TFS1_FROM_EXP)
}
#[must_use]
pub const fn exp_cb_zipcrypto_from_exp(lang: Lang) -> &'static str {
    pick(lang, T_EXP_CB_ZIPCRYPTO_FROM_EXP)
}
#[must_use]
pub const fn exp_cb_nested_ro(lang: Lang) -> &'static str {
    pick(lang, T_EXP_CB_NESTED_RO)
}
#[must_use]
pub const fn exp_cb_zip_saved(lang: Lang) -> &'static str {
    pick(lang, T_EXP_CB_ZIP_SAVED)
}
#[must_use]
pub const fn exp_cb_busy_save(lang: Lang) -> &'static str {
    pick(lang, T_EXP_CB_BUSY_SAVE)
}
#[must_use]
pub const fn exp_cb_root_zip_only(lang: Lang) -> &'static str {
    pick(lang, T_EXP_CB_ROOT_ZIP_ONLY)
}
#[must_use]
pub const fn exp_no_tfs2_pw_in_keyring(lang: Lang) -> &'static str {
    pick(lang, T_EXP_NO_TFS2_PW_IN_KEYRING)
}
#[must_use]
pub const fn exp_plain_file_no_ext(lang: Lang) -> &'static str {
    pick(lang, T_EXP_PLAIN_FILE_NO_EXT)
}
#[must_use]
pub const fn exp_prompt_open_file(lang: Lang) -> &'static str {
    pick(lang, T_EXP_PROMPT_OPEN_FILE)
}
#[must_use]
pub const fn exp_prompt_unlock_master(lang: Lang) -> &'static str {
    pick(lang, T_EXP_PROMPT_UNLOCK_MASTER)
}
#[must_use]
pub const fn exp_prompt_unlock_continue(lang: Lang) -> &'static str {
    pick(lang, T_EXP_PROMPT_UNLOCK_CONTINUE)
}
#[must_use]
pub const fn exp_session_unlocked(lang: Lang) -> &'static str {
    pick(lang, T_EXP_SESSION_UNLOCKED)
}
#[must_use]
pub const fn exp_pwgen_corrupt(lang: Lang) -> &'static str {
    pick(lang, T_EXP_PWGEN_CORRUPT)
}
#[must_use]
pub const fn exp_new_txt_where(lang: Lang) -> &'static str {
    pick(lang, T_EXP_NEW_TXT_WHERE)
}
#[must_use]
pub const fn exp_new_txt_title(lang: Lang) -> &'static str {
    pick(lang, T_EXP_NEW_TXT_TITLE)
}
#[must_use]
pub const fn exp_new_txt_hint(lang: Lang) -> &'static str {
    pick(lang, T_EXP_NEW_TXT_HINT)
}
#[must_use]
pub const fn exp_new_txt_root_zip_only(lang: Lang) -> &'static str {
    pick(lang, T_EXP_NEW_TXT_ROOT_ZIP_ONLY)
}
#[must_use]
pub const fn exp_prompt_new_txt_pw(lang: Lang) -> &'static str {
    pick(lang, T_EXP_PROMPT_NEW_TXT_PW)
}
#[must_use]
pub const fn exp_enc_file_exists(lang: Lang) -> &'static str {
    pick(lang, T_EXP_ENC_FILE_EXISTS)
}
#[must_use]
pub const fn exp_new_txt_opened_disk(lang: Lang) -> &'static str {
    pick(lang, T_EXP_NEW_TXT_OPENED_DISK)
}
#[must_use]
pub const fn exp_new_txt_saved_zip(lang: Lang) -> &'static str {
    pick(lang, T_EXP_NEW_TXT_SAVED_ZIP)
}
#[must_use]
pub const fn exp_zip_file_exists(lang: Lang) -> &'static str {
    pick(lang, T_EXP_ZIP_FILE_EXISTS)
}
#[must_use]
pub const fn exp_new_txt_opened_zip(lang: Lang) -> &'static str {
    pick(lang, T_EXP_NEW_TXT_OPENED_ZIP)
}
#[must_use]
pub const fn exp_pick_enc_files(lang: Lang) -> &'static str {
    pick(lang, T_EXP_PICK_ENC_FILES)
}
#[must_use]
pub const fn exp_worker_crashed(lang: Lang) -> &'static str {
    pick(lang, T_EXP_WORKER_CRASHED)
}
#[must_use]
pub const fn exp_shred_cancelled(lang: Lang) -> &'static str {
    pick(lang, T_EXP_SHRED_CANCELLED)
}
#[must_use]
pub const fn exp_shred_done(lang: Lang) -> &'static str {
    pick(lang, T_EXP_SHRED_DONE)
}
#[must_use]
pub const fn exp_del_zip_cancelled(lang: Lang) -> &'static str {
    pick(lang, T_EXP_DEL_ZIP_CANCELLED)
}
#[must_use]
pub const fn exp_del_zip_done(lang: Lang) -> &'static str {
    pick(lang, T_EXP_DEL_ZIP_DONE)
}
#[must_use]
pub const fn exp_extract_cancelled(lang: Lang) -> &'static str {
    pick(lang, T_EXP_EXTRACT_CANCELLED)
}
#[must_use]
pub const fn exp_extract_arch_cancelled(lang: Lang) -> &'static str {
    pick(lang, T_EXP_EXTRACT_ARCH_CANCELLED)
}
#[must_use]
pub const fn exp_extract_tfs1_optin(lang: Lang) -> &'static str {
    pick(lang, T_EXP_EXTRACT_TFS1_OPTIN)
}
#[must_use]
pub const fn exp_extract_zipcrypto_optin(lang: Lang) -> &'static str {
    pick(lang, T_EXP_EXTRACT_ZIPCRYPTO_OPTIN)
}
#[must_use]
pub const fn exp_import_cancelled(lang: Lang) -> &'static str {
    pick(lang, T_EXP_IMPORT_CANCELLED)
}
#[must_use]
pub const fn exp_pack_cancelled(lang: Lang) -> &'static str {
    pick(lang, T_EXP_PACK_CANCELLED)
}
#[must_use]
pub const fn exp_update_zip_cancelled(lang: Lang) -> &'static str {
    pick(lang, T_EXP_UPDATE_ZIP_CANCELLED)
}
#[must_use]
pub const fn exp_add_where(lang: Lang) -> &'static str {
    pick(lang, T_EXP_ADD_WHERE)
}
#[must_use]
pub const fn exp_add_regular_only(lang: Lang) -> &'static str {
    pick(lang, T_EXP_ADD_REGULAR_ONLY)
}
#[must_use]
pub const fn exp_name_conflict(lang: Lang) -> &'static str {
    pick(lang, T_EXP_NAME_CONFLICT)
}
#[must_use]
pub const fn exp_title_overwrite_zip(lang: Lang) -> &'static str {
    pick(lang, T_EXP_TITLE_OVERWRITE_ZIP)
}
#[must_use]
pub const fn exp_add_zip_overwrite_cancelled(lang: Lang) -> &'static str {
    pick(lang, T_EXP_ADD_ZIP_OVERWRITE_CANCELLED)
}
#[must_use]
pub const fn exp_title_shred_confirm(lang: Lang) -> &'static str {
    pick(lang, T_EXP_TITLE_SHRED_CONFIRM)
}
#[must_use]
pub const fn exp_shred_clause_add_zip(lang: Lang) -> &'static str {
    pick(lang, T_EXP_SHRED_CLAUSE_ADD_ZIP)
}
#[must_use]
pub const fn exp_shred_clause_import(lang: Lang) -> &'static str {
    pick(lang, T_EXP_SHRED_CLAUSE_IMPORT)
}
#[must_use]
pub const fn exp_shred_clause_pack(lang: Lang) -> &'static str {
    pick(lang, T_EXP_SHRED_CLAUSE_PACK)
}
#[must_use]
pub const fn exp_add_zip_shred_cancelled(lang: Lang) -> &'static str {
    pick(lang, T_EXP_ADD_ZIP_SHRED_CANCELLED)
}
#[must_use]
pub const fn exp_busy_update_zip(lang: Lang) -> &'static str {
    pick(lang, T_EXP_BUSY_UPDATE_ZIP)
}
#[must_use]
pub const fn exp_import_shred_cancelled(lang: Lang) -> &'static str {
    pick(lang, T_EXP_IMPORT_SHRED_CANCELLED)
}
#[must_use]
pub const fn exp_title_overwrite_file(lang: Lang) -> &'static str {
    pick(lang, T_EXP_TITLE_OVERWRITE_FILE)
}
#[must_use]
pub const fn exp_no_session_pw_add(lang: Lang) -> &'static str {
    pick(lang, T_EXP_NO_SESSION_PW_ADD)
}
#[must_use]
pub const fn exp_import_overwrite_cancelled(lang: Lang) -> &'static str {
    pick(lang, T_EXP_IMPORT_OVERWRITE_CANCELLED)
}
#[must_use]
pub const fn exp_busy_import(lang: Lang) -> &'static str {
    pick(lang, T_EXP_BUSY_IMPORT)
}
#[must_use]
pub const fn exp_pack_disk_only(lang: Lang) -> &'static str {
    pick(lang, T_EXP_PACK_DISK_ONLY)
}
#[must_use]
pub const fn exp_pick_pack_files(lang: Lang) -> &'static str {
    pick(lang, T_EXP_PICK_PACK_FILES)
}
#[must_use]
pub const fn exp_pack_title(lang: Lang) -> &'static str {
    pick(lang, T_EXP_PACK_TITLE)
}
#[must_use]
pub const fn exp_pack_hint(lang: Lang) -> &'static str {
    pick(lang, T_EXP_PACK_HINT)
}
#[must_use]
pub const fn exp_title_overwrite_vault(lang: Lang) -> &'static str {
    pick(lang, T_EXP_TITLE_OVERWRITE_VAULT)
}
#[must_use]
pub const fn exp_pack_shred_cancelled(lang: Lang) -> &'static str {
    pick(lang, T_EXP_PACK_SHRED_CANCELLED)
}
#[must_use]
pub const fn exp_no_session_pw_pack(lang: Lang) -> &'static str {
    pick(lang, T_EXP_NO_SESSION_PW_PACK)
}
#[must_use]
pub const fn exp_pack_disk_only_short(lang: Lang) -> &'static str {
    pick(lang, T_EXP_PACK_DISK_ONLY_SHORT)
}
#[must_use]
pub const fn exp_busy_pack(lang: Lang) -> &'static str {
    pick(lang, T_EXP_BUSY_PACK)
}
#[must_use]
pub const fn exp_extract_select_prompt(lang: Lang) -> &'static str {
    pick(lang, T_EXP_EXTRACT_SELECT_PROMPT)
}
#[must_use]
pub const fn exp_extract_title(lang: Lang) -> &'static str {
    pick(lang, T_EXP_EXTRACT_TITLE)
}
#[must_use]
pub const fn exp_extract_confirm_pick(lang: Lang) -> &'static str {
    pick(lang, T_EXP_EXTRACT_CONFIRM_PICK)
}
#[must_use]
pub const fn exp_pick_extract_save(lang: Lang) -> &'static str {
    pick(lang, T_EXP_PICK_EXTRACT_SAVE)
}
#[must_use]
pub const fn exp_dest_not_dir_or_link(lang: Lang) -> &'static str {
    pick(lang, T_EXP_DEST_NOT_DIR_OR_LINK)
}
#[must_use]
pub const fn exp_extract_overwrite_msg(lang: Lang) -> &'static str {
    pick(lang, T_EXP_EXTRACT_OVERWRITE_MSG)
}
#[must_use]
pub const fn exp_extract_atomic_msg(lang: Lang) -> &'static str {
    pick(lang, T_EXP_EXTRACT_ATOMIC_MSG)
}
#[must_use]
pub const fn exp_extract_select_short(lang: Lang) -> &'static str {
    pick(lang, T_EXP_EXTRACT_SELECT_SHORT)
}
#[must_use]
pub const fn exp_busy_extract_arch(lang: Lang) -> &'static str {
    pick(lang, T_EXP_BUSY_EXTRACT_ARCH)
}
#[must_use]
pub const fn exp_busy_decrypt_disk(lang: Lang) -> &'static str {
    pick(lang, T_EXP_BUSY_DECRYPT_DISK)
}
#[must_use]
pub const fn exp_no_pw_sos_tfs1(lang: Lang) -> &'static str {
    pick(lang, T_EXP_NO_PW_SOS_TFS1)
}
#[must_use]
pub const fn exp_no_pw_session_decrypt(lang: Lang) -> &'static str {
    pick(lang, T_EXP_NO_PW_SESSION_DECRYPT)
}
#[must_use]
pub const fn exp_unlock_ssbk_short(lang: Lang) -> &'static str {
    pick(lang, T_EXP_UNLOCK_SSBK_SHORT)
}
#[must_use]
pub const fn exp_no_key_age(lang: Lang) -> &'static str {
    pick(lang, T_EXP_NO_KEY_AGE)
}
#[must_use]
pub const fn exp_mkdir_disk_only(lang: Lang) -> &'static str {
    pick(lang, T_EXP_MKDIR_DISK_ONLY)
}
#[must_use]
pub const fn exp_mkdir_title(lang: Lang) -> &'static str {
    pick(lang, T_EXP_MKDIR_TITLE)
}
#[must_use]
pub const fn exp_mkdir_hint(lang: Lang) -> &'static str {
    pick(lang, T_EXP_MKDIR_HINT)
}
#[must_use]
pub const fn exp_mkdir_disk_only2(lang: Lang) -> &'static str {
    pick(lang, T_EXP_MKDIR_DISK_ONLY2)
}
#[must_use]
pub const fn exp_item_exists(lang: Lang) -> &'static str {
    pick(lang, T_EXP_ITEM_EXISTS)
}
#[must_use]
pub const fn exp_folder_created(lang: Lang) -> &'static str {
    pick(lang, T_EXP_FOLDER_CREATED)
}
#[must_use]
pub const fn exp_rename_title(lang: Lang) -> &'static str {
    pick(lang, T_EXP_RENAME_TITLE)
}
#[must_use]
pub const fn exp_rename_hint(lang: Lang) -> &'static str {
    pick(lang, T_EXP_RENAME_HINT)
}
#[must_use]
pub const fn exp_src_not_found(lang: Lang) -> &'static str {
    pick(lang, T_EXP_SRC_NOT_FOUND)
}
#[must_use]
pub const fn exp_rename_symlink_denied(lang: Lang) -> &'static str {
    pick(lang, T_EXP_RENAME_SYMLINK_DENIED)
}
#[must_use]
pub const fn exp_renamed_ok(lang: Lang) -> &'static str {
    pick(lang, T_EXP_RENAMED_OK)
}
#[must_use]
pub const fn exp_del_symlink_denied(lang: Lang) -> &'static str {
    pick(lang, T_EXP_DEL_SYMLINK_DENIED)
}
#[must_use]
pub const fn exp_del_arch_root_only(lang: Lang) -> &'static str {
    pick(lang, T_EXP_DEL_ARCH_ROOT_ONLY)
}
#[must_use]
pub const fn exp_file_deleted(lang: Lang) -> &'static str {
    pick(lang, T_EXP_FILE_DELETED)
}
#[must_use]
pub const fn exp_empty_dir_deleted(lang: Lang) -> &'static str {
    pick(lang, T_EXP_EMPTY_DIR_DELETED)
}
#[must_use]
pub const fn exp_del_dir_failed(lang: Lang) -> &'static str {
    pick(lang, T_EXP_DEL_DIR_FAILED)
}
#[must_use]
pub const fn exp_busy_shred(lang: Lang) -> &'static str {
    pick(lang, T_EXP_BUSY_SHRED)
}
#[must_use]
pub const fn exp_busy_del_zip(lang: Lang) -> &'static str {
    pick(lang, T_EXP_BUSY_DEL_ZIP)
}
#[must_use]
pub const fn exp_audit_cancelled(lang: Lang) -> &'static str {
    pick(lang, T_EXP_AUDIT_CANCELLED)
}
#[must_use]
pub const fn exp_audit_running(lang: Lang) -> &'static str {
    pick(lang, T_EXP_AUDIT_RUNNING)
}
#[must_use]
pub const fn pwp_title(lang: Lang) -> &'static str {
    pick(lang, T_PWP_TITLE)
}
#[must_use]
pub const fn pwp_remember(on: bool, lang: Lang) -> &'static str {
    if on {
        pick(lang, T_PWP_REM_ON)
    } else {
        pick(lang, T_PWP_REM_OFF)
    }
}
#[must_use]
pub const fn pwp_hint(lang: Lang) -> &'static str {
    pick(lang, T_PWP_HINT)
}

// ---------------------------------------------------------------------------
// Dynamic formatted strings for `explorer_window.rs`
// ---------------------------------------------------------------------------

#[must_use]
pub fn format_pwgen_copied(clear_secs: u64, lang: Lang) -> String {
    match lang {
        Lang::En => format!(
            "Generated password copied to protected clipboard (no history/cloud; auto-clears in {clear_secs} s)."
        ),
        Lang::Ru => format!(
            "Сгенерированный пароль скопирован в защищённый буфер (без истории и облака, очистка через {clear_secs} с)."
        ),
        Lang::De => format!(
            "Passwort in geschützte Zwischenablage kopiert (ohne Verlauf/Cloud, Auto-Löschung in {clear_secs} s)."
        ),
        Lang::Fr => format!(
            "Mot de passe copié dans le presse-papiers protégé (sans historique/cloud, effacement dans {clear_secs} s)."
        ),
        Lang::Es => format!(
            "Contraseña copiada al portapapeles protegido (sin historial ni nube, borrado en {clear_secs} s)."
        ),
        Lang::PtBr => format!(
            "Senha copiada para a área de transferência protegida (sem histórico/nuvem, limpeza automática em {clear_secs} s)."
        ),
        Lang::ZhCn => {
            format!("生成的密码已复制到受保护剪贴板（无历史/云同步，{clear_secs} 秒后自动清除）。")
        }
        Lang::Ja => {
            format!("生成パスワードを保護クリップボードにコピーしました（履歴・クラウドなし、{clear_secs}秒後に消去）。")
        }
    }
}

#[must_use]
pub fn format_extracted_from_archive(bytes: u64, lang: Lang) -> String {
    let sz = format_bytes(bytes, lang);
    match lang {
        Lang::En => format!("File atomically extracted from archive to disk ({sz})."),
        Lang::Ru => format!("Файл атомарно извлечён из архива на диск ({sz})."),
        Lang::De => format!("Datei atomar aus dem Archiv auf den Datenträger entpackt ({sz})."),
        Lang::Fr => format!("Fichier extrait atomiquement de l'archive sur disque ({sz})."),
        Lang::Es => format!("Archivo extraído atómicamente del contenedor al disco ({sz})."),
        Lang::PtBr => format!("Arquivo extraído atomicamente do contêiner para o disco ({sz})."),
        Lang::ZhCn => format!("已将文件从压缩包原子提取到磁盘（{sz}）。"),
        Lang::Ja => format!("アーカイブからファイルをディスクへアトミックに抽出しました（{sz}）。"),
    }
}

#[must_use]
pub fn format_import_interrupted(encrypted: usize, during_shred: bool, lang: Lang) -> String {
    if during_shred {
        match lang {
            Lang::En => {
                let unit = if encrypted == 1 { "file" } else { "files" };
                format!(
                    "Import interrupted during shredding: created {encrypted} .tfs2 {unit}, source shredding stopped — check original files."
                )
            }
            Lang::Ru => format!(
                "Импорт прерван во время шреддера: создано .tfs2 ({encrypted}), уничтожение исходников остановлено — проверьте состояние исходных файлов."
            ),
            Lang::De => format!(
                "Import beim Schreddern unterbrochen: .tfs2 erstellt ({encrypted}), Löschen gestoppt — Originaldateien prüfen."
            ),
            Lang::Fr => {
                let created = if encrypted <= 1 { "créé" } else { "créés" };
                format!(
                    "Importation interrompue pendant le broyage : {encrypted} .tfs2 {created}, broyage arrêté — vérifiez les fichiers originaux."
                )
            }
            Lang::Es => {
                let created = if encrypted == 1 { "creado" } else { "creados" };
                format!(
                    "Importación interrumpida durante la trituración: {encrypted} .tfs2 {created}, trituración detenida — revise los originales."
                )
            }
            Lang::PtBr => {
                let created = if encrypted == 1 { "criado" } else { "criados" };
                format!(
                    "Importação interrompida durante a trituração: {encrypted} .tfs2 {created}, trituração parada — verifique os originais."
                )
            }
            Lang::ZhCn => {
                format!("粉碎原文件时导入被中断：已创建 {encrypted} 个 .tfs2，粉碎已停止 — 请检查原文件状态。")
            }
            Lang::Ja => {
                format!("完全削除中にインポートが中断されました: .tfs2 を {encrypted} 件作成、削除を停止 — 元ファイルを確認してください。")
            }
        }
    } else {
        match lang {
            Lang::En => {
                let unit = if encrypted == 1 { "file" } else { "files" };
                format!("Import interrupted after creating {encrypted} .tfs2 {unit}; original files kept.")
            }
            Lang::Ru => format!("Импорт прерван после создания .tfs2 ({encrypted}); исходные файлы сохранены."),
            Lang::De => format!("Import nach Erstellung von {encrypted} .tfs2 unterbrochen; Originaldateien erhalten."),
            Lang::Fr => format!("Importation interrompue après création de {encrypted} .tfs2 ; originaux conservés."),
            Lang::Es => format!("Importación interrumpida tras crear {encrypted} .tfs2; archivos originales conservados."),
            Lang::PtBr => format!("Importação interrompida após criar {encrypted} .tfs2; arquivos originais mantidos."),
            Lang::ZhCn => format!("创建 {encrypted} 个 .tfs2 后导入被中断；原文件已保留。"),
            Lang::Ja => format!(".tfs2 を {encrypted} 件作成した後に中断されました。元ファイルは保持されます。"),
        }
    }
}

#[must_use]
pub fn format_zip_added_summary(added: usize, shredded: u64, lang: Lang) -> String {
    let files = format_files_count(added as u64, lang);
    if shredded > 0 {
        match lang {
            Lang::En => format!("Atomically added to TFS2 ZIP vault: {files}; originals shredded after verification: {shredded}."),
            Lang::Ru => format!("Атомарно добавлено в TFS2 ZIP-сейф: {files}; уничтожено исходников после проверки: {shredded}."),
            Lang::De => format!("Atomar zum TFS2-ZIP-Tresor hinzugefügt: {files}; nach Prüfung geschreddert: {shredded}."),
            Lang::Fr => format!("Ajouté atomiquement au coffre ZIP TFS2 : {files} ; originaux broyés après vérification : {shredded}."),
            Lang::Es => format!("Añadido atómicamente a la bóveda ZIP TFS2: {files}; originales triturados tras verificación: {shredded}."),
            Lang::PtBr => format!("Adicionado atomicamente ao cofre ZIP TFS2: {files}; originais triturados após verificação: {shredded}."),
            Lang::ZhCn => format!("已原子添加到 TFS2 ZIP 保险库：{files}；校验后已粉碎原文件：{shredded}。"),
            Lang::Ja => format!("TFS2 ZIP 保管庫へアトミックに追加: {files}。検証後の元ファイル削除: {shredded}。"),
        }
    } else {
        match lang {
            Lang::En => format!("Atomically added to TFS2 ZIP vault: {files} (0 plaintext temp bytes)."),
            Lang::Ru => format!("Атомарно добавлено в TFS2 ZIP-сейф: {files} (0 байт открытых временных файлов)."),
            Lang::De => format!("Atomar zum TFS2-ZIP-Tresor hinzugefügt: {files} (0 Klartext-Temp-Bytes)."),
            Lang::Fr => format!("Ajouté atomiquement au coffre ZIP TFS2 : {files} (0 octet temporaire en clair)."),
            Lang::Es => format!("Añadido atómicamente a la bóveda ZIP TFS2: {files} (0 bytes temporales en claro)."),
            Lang::PtBr => format!("Adicionado atomicamente ao cofre ZIP TFS2: {files} (0 bytes temporários em claro)."),
            Lang::ZhCn => format!("已原子添加到 TFS2 ZIP 保险库：{files}（磁盘 0 字节明文临时文件）。"),
            Lang::Ja => format!("TFS2 ZIP 保管庫へアトミックに追加: {files}（平文一時ファイル 0 バイト）。"),
        }
    }
}

#[must_use]
pub fn format_explorer_shred_confirm(item_count: usize, verify_clause: &str, lang: Lang) -> String {
    let objs = format_objects_count(item_count, lang);
    let notice = ssd_wear_leveling_notice(lang);
    match lang {
        Lang::En => format!(
            "Source file shredder is enabled ({objs}).\n\n\
             Originals will be permanently destroyed (CSPRNG + zeros + truncate + random MFT rename, bypassing Recycle Bin) ONLY after all files are {verify_clause}.\n\
             On any error, originals remain untouched (0 bytes modified).\n\n\
             {notice}\n\n\
             Continue with deleting the original files?"
        ),
        Lang::Ru => format!(
            "Включён шреддер исходных файлов ({objs}).\n\n\
             Оригиналы будут безвозвратно уничтожены (CSPRNG + нули + обнуление + случайное имя MFT, мимо Корзины) ТОЛЬКО после того, как все файлы будут {verify_clause}.\n\
             При любой ошибке оригиналы не будут затронуты (0 байт).\n\n\
             {notice}\n\n\
             Продолжить с удалением исходных файлов?"
        ),
        Lang::De => format!(
            "Quell-Schredder ist aktiviert ({objs}).\n\n\
             Originale werden NUR dauerhaft gelöscht (CSPRNG + Nullen + Kürzen + zufälliger MFT-Name, ohne Papierkorb), nachdem alle Dateien {verify_clause} wurden.\n\
             Bei jedem Fehler bleiben die Originale unberührt (0 Bytes).\n\n\
             {notice}\n\n\
             Mit dem Löschen der Originaldateien fortfahren?"
        ),
        Lang::Fr => format!(
            "Le broyeur de fichiers sources est activé ({objs}).\n\n\
             Les originaux seront détruits définitivement (CSPRNG + zéros + troncature + renommage MFT aléatoire, sans Corbeille) UNIQUEMENT après que tous les fichiers ont été {verify_clause}.\n\
             En cas d'erreur, les originaux restent intacts (0 octet).\n\n\
             {notice}\n\n\
             Continuer avec la suppression des fichiers originaux ?"
        ),
        Lang::Es => format!(
            "El triturador de archivos originales está activado ({objs}).\n\n\
             Los originales se destruirán permanentemente (CSPRNG + ceros + truncado + renombrado MFT aleatorio, sin Papelera) SOLO después de que todos los archivos hayan sido {verify_clause}.\n\
             Ante cualquier error, los originales permanecerán intactos (0 bytes).\n\n\
             {notice}\n\n\
             ¿Continuar con la eliminación de los archivos originales?"
        ),
        Lang::PtBr => format!(
            "O triturador de arquivos originais está ativado ({objs}).\n\n\
             Os originais serão destruídos permanentemente (CSPRNG + zeros + truncamento + renomeação MFT aleatória, sem Lixeira) SOMENTE depois que todos os arquivos forem {verify_clause}.\n\
             Em caso de erro, os originais permanecem intactos (0 bytes).\n\n\
             {notice}\n\n\
             Continuar com a exclusão dos arquivos originais?"
        ),
        Lang::ZhCn => format!(
            "已开启原文件粉碎（{objs}）。\n\n\
             仅在所有文件均已{verify_clause}后，才会永久销毁原文件（CSPRNG + 零填充 + 截断 + 随机 MFT 重命名，不进回收站）。\n\
             发生任何错误时，原文件完全不受影响（0 字节改动）。\n\n\
             {notice}\n\n\
             是否继续并删除原文件？"
        ),
        Lang::Ja => format!(
            "元ファイル完全削除が有効です（{objs}）。\n\n\
             全ファイルについて{verify_clause}した場合に限り、元ファイルを完全削除（CSPRNG + ゼロ上書き + 切り詰め + ランダム MFT 改名、ごみ箱なし）します。\n\
             エラー時は元ファイルに一切触れません（0 バイト）。\n\n\
             {notice}\n\n\
             元ファイルの削除を含めて続行しますか？"
        ),
    }
}

#[must_use]
pub fn format_zip_collisions_prompt(collisions: usize, lang: Lang) -> String {
    let objs = format_objects_count(collisions, lang);
    match lang {
        Lang::En => format!("The open TFS2 ZIP vault already contains {objs} with the same name.\n\nOverwrite existing files in the archive atomically?"),
        Lang::Ru => format!("В открытом TFS2 ZIP-сейфе уже есть {objs} с таким же именем.\n\nПерезаписать существующие файлы в архиве атомарно?"),
        Lang::De => format!("Der offene TFS2-ZIP-Tresor enthält bereits {objs} mit demselben Namen.\n\nVorhandene Dateien im Archiv atomar überschreiben?"),
        Lang::Fr => format!("Le coffre ZIP TFS2 ouvert contient déjà {objs} du même nom.\n\nRemplacer atomiquement les fichiers existants dans l'archive ?"),
        Lang::Es => format!("La bóveda ZIP TFS2 abierta ya contiene {objs} con el mismo nombre.\n\n¿Sobrescribir atómicamente los archivos existentes?"),
        Lang::PtBr => format!("O cofre ZIP TFS2 aberto já contém {objs} com o mesmo nome.\n\nSobrescrever atomicamente os arquivos existentes no cofre?"),
        Lang::ZhCn => format!("当前打开的 TFS2 ZIP 保险库中已存在 {objs}同名条目。\n\n是否原子覆盖压缩包中的现有文件？"),
        Lang::Ja => format!("開いている TFS2 ZIP 保管庫に同名の {objs}が既に存在します。\n\nアーカイブ内の既存ファイルをアトミックに上書きしますか？"),
    }
}

#[must_use]
pub fn format_zip_no_valid_files_skipped(skipped: usize, lang: Lang) -> String {
    match lang {
        Lang::En => {
            let unit = if skipped == 1 { "item" } else { "items" };
            format!("No eligible files selected to add to the ZIP vault: skipped {skipped} {unit} (invalid names, unreadable files, or duplicates).")
        }
        Lang::Ru => format!("Не выбрано подходящих файлов для добавления в ZIP-сейф: пропущено объектов — {skipped} (недопустимые имена, недоступные файлы или дубликаты)."),
        Lang::De => format!("Keine geeigneten Dateien für den ZIP-Tresor ausgewählt: {skipped} übersprungen (ungültige Namen, unlesbar oder Duplikate)."),
        Lang::Fr => {
            let ign = if skipped <= 1 { "ignoré" } else { "ignorés" };
            format!("Aucun fichier éligible sélectionné pour le coffre ZIP : {skipped} {ign} (noms invalides, illisibles ou doublons).")
        }
        Lang::Es => {
            let om = if skipped == 1 { "omitido" } else { "omitidos" };
            format!("No se seleccionaron archivos válidos para la bóveda ZIP: {skipped} {om} (nombres inválidos, inaccesibles o duplicados).")
        }
        Lang::PtBr => {
            let ign = if skipped == 1 { "ignorado" } else { "ignorados" };
            format!("Nenhum arquivo válido selecionado para o cofre ZIP: {skipped} {ign} (nomes inválidos, inacessíveis ou duplicados).")
        }
        Lang::ZhCn => format!("未选择可添加到 ZIP 保险库的有效文件：已跳过 {skipped} 项（名称无效、文件不可读或重复）。"),
        Lang::Ja => format!("ZIP 保管庫へ追加できるファイルがありません: {skipped} 件スキップ（無効名・読込不可・重複）。"),
    }
}

#[must_use]
pub fn format_disk_import_no_regular(skipped: usize, lang: Lang) -> String {
    match lang {
        Lang::En => {
            let unit = if skipped == 1 { "item" } else { "items" };
            format!("No regular files to encrypt: skipped {skipped} {unit} (folders and duplicates are skipped; for folders use \"+ Create -> New .zip.tfs2 vault\").")
        }
        Lang::Ru => format!("Нет обычных файлов для шифрования: пропущено объектов — {skipped} (папки и дубликаты пропускаются; для папок используйте «+ Создать → Новый архив .zip.tfs2»)."),
        Lang::De => format!("Keine regulären Dateien zum Verschlüsseln: {skipped} übersprungen (Ordner und Duplikate werden übersprungen; für Ordner nutzen Sie „+ Erstellen → Neues .zip.tfs2-Archiv“)."),
        Lang::Fr => {
            let ign = if skipped <= 1 { "ignoré" } else { "ignorés" };
            format!("Aucun fichier régulier à chiffrer : {skipped} {ign} (dossiers et doublons ignorés ; pour les dossiers utilisez « + Créer → Nouvelle archive .zip.tfs2 »).")
        }
        Lang::Es => {
            let om = if skipped == 1 { "omitido" } else { "omitidos" };
            format!("No hay archivos regulares para cifrar: {skipped} {om} (carpetas y duplicados se omiten; para carpetas use «+ Crear → Nueva bóveda .zip.tfs2»).")
        }
        Lang::PtBr => {
            let ign = if skipped == 1 { "ignorado" } else { "ignorados" };
            format!("Nenhum arquivo comum para criptografar: {skipped} {ign} (pastas e duplicatas ignoradas; para pastas use \"+ Criar → Novo cofre .zip.tfs2\").")
        }
        Lang::ZhCn => format!("没有可加密的普通文件：已跳过 {skipped} 项（已跳过文件夹和重复项；文件夹请使用“+ 新建 → 新建 .zip.tfs2 压缩库”）。"),
        Lang::Ja => format!("暗号化できる通常ファイルがありません: {skipped} 件スキップ（フォルダ・重複は除外、フォルダには「+ 新規作成 → 新規 .zip.tfs2 保管庫」を使用）。"),
    }
}

#[must_use]
pub fn format_disk_import_summary(
    encrypted: usize,
    shredded: usize,
    skipped: usize,
    lang: Lang,
) -> String {
    let files = format_files_count(encrypted as u64, lang);
    if shredded > 0 {
        if skipped > 0 {
            return match lang {
                Lang::En => format!("Encrypted to TFS2: {encrypted}, originals shredded after verification: {shredded}, skipped: {skipped}."),
                Lang::Ru => format!("Зашифровано в TFS2: {encrypted}, уничтожено исходников после проверки: {shredded}, пропущено: {skipped}."),
                Lang::De => format!("In TFS2 verschlüsselt: {encrypted}, Originale nach Prüfung geschreddert: {shredded}, übersprungen: {skipped}."),
                Lang::Fr => format!("Chiffré en TFS2 : {encrypted}, originaux broyés après vérification : {shredded}, ignorés : {skipped}."),
                Lang::Es => format!("Cifrado en TFS2: {encrypted}, originales triturados tras verificación: {shredded}, omitidos: {skipped}."),
                Lang::PtBr => format!("Criptografado em TFS2: {encrypted}, originais triturados após verificação: {shredded}, ignorados: {skipped}."),
                Lang::ZhCn => format!("已加密为 TFS2：{encrypted}，校验后已粉碎原文件：{shredded}，已跳过：{skipped}。"),
                Lang::Ja => format!("TFS2 暗号化: {encrypted}、検証後の元ファイル削除: {shredded}、スキップ: {skipped}。"),
            };
        }
        return match lang {
            Lang::En => format!("Encrypted to TFS2: {encrypted}, originals shredded after verification: {shredded}."),
            Lang::Ru => format!("Зашифровано в TFS2: {encrypted}, уничтожено исходников после проверки: {shredded}."),
            Lang::De => format!("In TFS2 verschlüsselt: {encrypted}, Originale nach Prüfung geschreddert: {shredded}."),
            Lang::Fr => format!("Chiffré en TFS2 : {encrypted}, originaux broyés après vérification : {shredded}."),
            Lang::Es => format!("Cifrado en TFS2: {encrypted}, originales triturados tras verificación: {shredded}."),
            Lang::PtBr => format!("Criptografado em TFS2: {encrypted}, originais triturados após verificação: {shredded}."),
            Lang::ZhCn => format!("已加密为 TFS2：{encrypted}，校验后已粉碎原文件：{shredded}。"),
            Lang::Ja => format!("TFS2 暗号化: {encrypted}、検証後の元ファイル削除: {shredded}。"),
        };
    }
    if skipped > 0 {
        return match lang {
            Lang::En => format!("Encrypted to TFS2: {files}, skipped: {skipped} (atomic)."),
            Lang::Ru => format!("Зашифровано в TFS2: {files}, пропущено: {skipped} (атомарно)."),
            Lang::De => {
                format!("In TFS2 verschlüsselt: {files}, übersprungen: {skipped} (atomar).")
            }
            Lang::Fr => format!("Chiffré en TFS2 : {files}, ignorés : {skipped} (atomique)."),
            Lang::Es => format!("Cifrado en TFS2: {files}, omitidos: {skipped} (atómico)."),
            Lang::PtBr => {
                format!("Criptografado em TFS2: {files}, ignorados: {skipped} (atômico).")
            }
            Lang::ZhCn => format!("已加密为 TFS2：{files}，已跳过：{skipped}（原子操作）。"),
            Lang::Ja => format!("TFS2 暗号化: {files}、スキップ: {skipped}（アトミック）。"),
        };
    }
    match lang {
        Lang::En => format!("Encrypted to TFS2: {files} (atomic, 0 temp traces)."),
        Lang::Ru => format!("Зашифровано в TFS2: {files} (атомарно, 0 временных следов)."),
        Lang::De => format!("In TFS2 verschlüsselt: {files} (atomar, 0 temporäre Spuren)."),
        Lang::Fr => format!("Chiffré en TFS2 : {files} (atomique, 0 trace temporaire)."),
        Lang::Es => format!("Cifrado en TFS2: {files} (atómico, 0 rastros temporales)."),
        Lang::PtBr => format!("Criptografado em TFS2: {files} (atômico, 0 rastros temporários)."),
        Lang::ZhCn => format!("已加密为 TFS2：{files}（原子操作，0 临时痕迹）。"),
        Lang::Ja => format!("TFS2 暗号化: {files}（アトミック、一時ファイル痕跡 0）。"),
    }
}

#[must_use]
pub fn format_overwrite_tfs2_prompt(stem: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("File \"{stem}.tfs2\" already exists. Overwrite it atomically?"),
        Lang::Ru => format!("Файл «{stem}.tfs2» уже существует. Перезаписать его атомарно?"),
        Lang::De => format!("Die Datei „{stem}.tfs2“ existiert bereits. Atomar überschreiben?"),
        Lang::Fr => format!("Le fichier « {stem}.tfs2 » existe déjà. Le remplacer atomiquement ?"),
        Lang::Es => format!("El archivo «{stem}.tfs2» ya existe. ¿Sobrescribirlo atómicamente?"),
        Lang::PtBr => format!("O arquivo \"{stem}.tfs2\" já existe. Sobrescrevê-lo atomicamente?"),
        Lang::ZhCn => format!("文件“{stem}.tfs2”已存在。是否原子覆盖？"),
        Lang::Ja => {
            format!("ファイル「{stem}.tfs2」は既に存在します。アトミックに上書きしますか？")
        }
    }
}

#[must_use]
pub fn format_overwrite_named_prompt(name: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("File \"{name}\" already exists. Overwrite it atomically?"),
        Lang::Ru => format!("Файл «{name}» уже существует. Перезаписать его атомарно?"),
        Lang::De => format!("Die Datei „{name}“ existiert bereits. Atomar überschreiben?"),
        Lang::Fr => format!("Le fichier « {name} » existe déjà. Le remplacer atomiquement ?"),
        Lang::Es => format!("El archivo «{name}» ya existe. ¿Sobrescribirlo atómicamente?"),
        Lang::PtBr => format!("O arquivo \"{name}\" já existe. Sobrescrevê-lo atomicamente?"),
        Lang::ZhCn => format!("文件“{name}”已存在。是否原子覆盖？"),
        Lang::Ja => format!("ファイル「{name}」は既に存在します。アトミックに上書きしますか？"),
    }
}

#[must_use]
pub fn format_zip_vault_created(summary: &ZipVaultSummary, lang: Lang) -> String {
    let files = format_files_count(summary.entry_count as u64, lang);
    let sz = format_bytes(summary.encrypted_tfs2_bytes, lang);
    let shredded = summary.shredded_sources;
    if shredded > 0 {
        match lang {
            Lang::En => format!("Created TFS2 ZIP vault ({files}, {sz}); originals shredded after verification: {shredded}."),
            Lang::Ru => format!("Создан TFS2 ZIP-сейф ({files}, {sz}); уничтожено исходников после проверки: {shredded}."),
            Lang::De => format!("TFS2-ZIP-Tresor erstellt ({files}, {sz}); Originale nach Prüfung geschreddert: {shredded}."),
            Lang::Fr => format!("Coffre ZIP TFS2 créé ({files}, {sz}) ; originaux broyés après vérification : {shredded}."),
            Lang::Es => format!("Creada bóveda ZIP TFS2 ({files}, {sz}); originales triturados tras verificación: {shredded}."),
            Lang::PtBr => format!("Cofre ZIP TFS2 criado ({files}, {sz}); originais triturados após verificação: {shredded}."),
            Lang::ZhCn => format!("已创建 TFS2 ZIP 保险库（{files}，{sz}）；校验后已粉碎原文件：{shredded}。"),
            Lang::Ja => format!("TFS2 ZIP 保管庫を作成しました（{files}、{sz}）。検証後の元ファイル削除: {shredded}。"),
        }
    } else {
        match lang {
            Lang::En => format!("Created encrypted TFS2 ZIP vault ({files}, {sz} • 0 bytes of temporary .zip on disk)."),
            Lang::Ru => format!("Создан зашифрованный ZIP-сейф TFS2 ({files}, {sz} • 0 байт временного .zip на диске)."),
            Lang::De => format!("Verschlüsselter TFS2-ZIP-Tresor erstellt ({files}, {sz} • 0 Bytes temporäre .zip-Daten)."),
            Lang::Fr => format!("Coffre ZIP TFS2 chiffré créé ({files}, {sz} • 0 octet de .zip temporaire sur disque)."),
            Lang::Es => format!("Creada bóveda ZIP TFS2 cifrada ({files}, {sz} • 0 bytes de .zip temporal en disco)."),
            Lang::PtBr => format!("Cofre ZIP TFS2 criptografado criado ({files}, {sz} • 0 bytes de .zip temporário)."),
            Lang::ZhCn => format!("已创建加密 TFS2 ZIP 保险库（{files}，{sz} • 磁盘 0 字节临时 .zip）。"),
            Lang::Ja => format!("暗号化 TFS2 ZIP 保管庫を作成しました（{files}、{sz} • 一時 .zip 書き込み 0 バイト）。"),
        }
    }
}

#[must_use]
pub fn format_disk_decrypted_kind(kind: &'static str, written: u64, lang: Lang) -> String {
    let sz = format_bytes(written, lang);
    match kind {
        "sos_tfs1" => match lang {
            Lang::En => format!("SendOtherSocials TFS1 container atomically extracted ({sz})."),
            Lang::Ru => format!("Контейнер SendOtherSocials TFS1 атомарно извлечён ({sz})."),
            Lang::De => format!("SendOtherSocials-TFS1-Container atomar entpackt ({sz})."),
            Lang::Fr => format!("Conteneur SendOtherSocials TFS1 extrait atomiquement ({sz})."),
            Lang::Es => format!("Contenedor SendOtherSocials TFS1 extraído atómicamente ({sz})."),
            Lang::PtBr => format!("Contêiner SendOtherSocials TFS1 extraído atomicamente ({sz})."),
            Lang::ZhCn => format!("已原子提取 SendOtherSocials TFS1 容器（{sz}）。"),
            Lang::Ja => {
                format!("SendOtherSocials TFS1 コンテナをアトミックに抽出しました（{sz}）。")
            }
        },
        "ssp1" => match lang {
            Lang::En => format!("SSP1 PQ file atomically decrypted to disk ({sz})."),
            Lang::Ru => format!("Файл SSP1 PQ атомарно расшифрован на диск ({sz})."),
            Lang::De => format!("SSP1-PQ-Datei atomar auf den Datenträger entschlüsselt ({sz})."),
            Lang::Fr => format!("Fichier SSP1 PQ déchiffré atomiquement sur disque ({sz})."),
            Lang::Es => format!("Archivo SSP1 PQ descifrado atómicamente al disco ({sz})."),
            Lang::PtBr => {
                format!("Arquivo SSP1 PQ descriptografado atomicamente para o disco ({sz}).")
            }
            Lang::ZhCn => format!("已将 SSP1 PQ 文件原子解密到磁盘（{sz}）。"),
            Lang::Ja => format!("SSP1 PQ ファイルをディスクへアトミックに復号しました（{sz}）。"),
        },
        "age" => match lang {
            Lang::En => format!(".age file atomically decrypted to disk ({sz})."),
            Lang::Ru => format!("Файл .age атомарно расшифрован на диск ({sz})."),
            Lang::De => format!(".age-Datei atomar auf den Datenträger entschlüsselt ({sz})."),
            Lang::Fr => format!("Fichier .age déchiffré atomiquement sur disque ({sz})."),
            Lang::Es => format!("Archivo .age descifrado atómicamente al disco ({sz})."),
            Lang::PtBr => {
                format!("Arquivo .age descriptografado atomicamente para o disco ({sz}).")
            }
            Lang::ZhCn => format!("已将 .age 文件原子解密到磁盘（{sz}）。"),
            Lang::Ja => format!(".age ファイルをディスクへアトミックに復号しました（{sz}）。"),
        },
        _ => match lang {
            Lang::En => format!("File atomically decrypted to disk ({sz})."),
            Lang::Ru => format!("Файл атомарно расшифрован на диск ({sz})."),
            Lang::De => format!("Datei atomar auf den Datenträger entschlüsselt ({sz})."),
            Lang::Fr => format!("Fichier déchiffré atomiquement sur disque ({sz})."),
            Lang::Es => format!("Archivo descifrado atómicamente al disco ({sz})."),
            Lang::PtBr => format!("Arquivo descriptografado atomicamente para o disco ({sz})."),
            Lang::ZhCn => format!("文件已原子解密到磁盘（{sz}）。"),
            Lang::Ja => format!("ファイルをディスクへアトミックに復号しました（{sz}）。"),
        },
    }
}

#[must_use]
pub fn format_audit_summary(summary: &VaultAuditSummary, lang: Lang) -> String {
    if lang == Lang::Ru {
        return summary.summary_ru();
    }
    let files = format_files_count(summary.total_checked, lang);
    let (ok, bad, nomac) = (
        summary.ok_count,
        summary.corrupted_count,
        summary.unauthenticated_count,
    );
    let mut out = match lang {
        Lang::En => {
            format!("Checked {files}: OK — {ok} / corrupted — {bad} / no MAC — {nomac}")
        }
        Lang::Ru => {
            let rem100 = summary.total_checked % 100;
            let verb = if summary.total_checked % 10 == 1 && rem100 != 11 {
                "Проверен"
            } else {
                "Проверено"
            };
            format!("{verb} {files}: OK — {ok} / повреждено — {bad} / без MAC — {nomac}")
        }
        Lang::De => format!("Geprüft {files}: OK — {ok} / beschädigt — {bad} / ohne MAC — {nomac}"),
        Lang::Fr => {
            format!("Vérifié : {files} • OK — {ok} / corrompus — {bad} / sans MAC — {nomac}")
        }
        Lang::Es => {
            let verb = if summary.total_checked == 1 {
                "Verificado"
            } else {
                "Verificados"
            };
            format!("{verb} {files}: OK — {ok} / dañados — {bad} / sin MAC — {nomac}")
        }
        Lang::PtBr => {
            let verb = if summary.total_checked == 1 {
                "Verificado"
            } else {
                "Verificados"
            };
            format!("{verb} {files}: OK — {ok} / corrompidos — {bad} / sem MAC — {nomac}")
        }
        Lang::ZhCn => format!("已校验 {files}：正常 — {ok} / 损坏 — {bad} / 无 MAC — {nomac}"),
        Lang::Ja => format!("{files}を検査: OK — {ok} / 破損 — {bad} / MAC なし — {nomac}"),
    };
    if summary.needs_key_count > 0 {
        let lbl = match lang {
            Lang::En => "key needed",
            Lang::Ru => "требуется ключ",
            Lang::De => "Schlüssel erforderlich",
            Lang::Fr => "clé requise",
            Lang::Es => "requiere clave",
            Lang::PtBr => "precisa de chave",
            Lang::ZhCn => "需要密钥",
            Lang::Ja => "鍵が必要",
        };
        let _ = write!(out, " / {lbl} — {}", summary.needs_key_count);
    }
    if summary.weak_zipcrypto_count > 0 {
        let lbl = match lang {
            Lang::En => "weak ZipCrypto",
            Lang::Ru => "слабый ZipCrypto",
            Lang::De => "schwaches ZipCrypto",
            Lang::Fr => "ZipCrypto faible",
            Lang::Es => "ZipCrypto débil",
            Lang::PtBr => "ZipCrypto fraco",
            Lang::ZhCn => "弱加密 ZipCrypto",
            Lang::Ja => "脆弱 ZipCrypto",
        };
        let _ = write!(out, " / {lbl} — {}", summary.weak_zipcrypto_count);
    }
    if summary.skipped_symlinks > 0 {
        let n = summary.skipped_symlinks;
        let suffix = match lang {
            Lang::En => format!(" (skipped symlinks: {n})"),
            Lang::Ru => format!(" (пропущено ссылок: {n})"),
            Lang::De => format!(" (Symlinks übersprungen: {n})"),
            Lang::Fr => format!(" (liens ignorés : {n})"),
            Lang::Es => format!(" (enlaces omitidos: {n})"),
            Lang::PtBr => format!(" (links ignorados: {n})"),
            Lang::ZhCn => format!("（已跳过符号链接：{n}）"),
            Lang::Ja => format!("（シンボリックリンク除外: {n}）"),
        };
        out.push_str(&suffix);
    }
    out
}
