//! Top-8 localization tables for Main Window (`window.rs` & `paint.rs`).

use pccryptor_core::{pick, FileFormat, Lang, OperationMode};

use crate::i18n_gui::errors_ui::{format_bytes, format_speed};
use crate::i18n_gui::L8;

const T_SUBTITLE: L8 = [
    "Local encryption • 100% offline",
    "Локальное шифрование • 100% офлайн",
    "Lokale Verschlüsselung • 100% offline",
    "Chiffrement local • 100% hors ligne",
    "Cifrado local • 100% sin conexión",
    "Criptografia local • 100% offline",
    "本地加密 • 100% 离线",
    "ローカル暗号化 • 完全オフライン",
];
const T_BADGE_WDA_ON: L8 = [
    "Screen Shield (WDA)",
    "Защита экрана (WDA)",
    "Bildschutz (WDA)",
    "Écran protégé (WDA)",
    "Escudo de pantalla (WDA)",
    "Escudo de tela (WDA)",
    "防截屏保护 (WDA)",
    "画面保護 (WDA)",
];
const T_BADGE_WDA_OFF: L8 = [
    "Screen Shield: Off",
    "Защита экрана: выкл",
    "Bildschutz: Aus",
    "Écran protégé : Non",
    "Escudo de pantalla: Off",
    "Escudo de tela: Off",
    "防截屏保护：关",
    "画面保護：オフ",
];
const T_WDA_FAILED_BANNER: L8 = [
    "Warning: Windows rejected WDA_EXCLUDEFROMCAPTURE — screen capture protection is inactive and password reveal is blocked.",
    "Внимание: Windows отклонила WDA_EXCLUDEFROMCAPTURE — защита от снимков экрана не активна, показ пароля заблокирован.",
    "Warnung: Windows hat WDA_EXCLUDEFROMCAPTURE abgelehnt — Bildschirmschutz ist inaktiv, Passwortanzeige gesperrt.",
    "Attention : Windows a rejeté WDA_EXCLUDEFROMCAPTURE — protection anti-capture inactive, affichage du mot de passe bloqué.",
    "Atención: Windows rechazó WDA_EXCLUDEFROMCAPTURE — protección de pantalla inactiva, mostrar contraseña bloqueado.",
    "Atenção: o Windows rejeitou WDA_EXCLUDEFROMCAPTURE — proteção de tela inativa, exibição de senha bloqueada.",
    "警告：Windows 拒绝了 WDA_EXCLUDEFROMCAPTURE — 防截屏保护未激活，已禁止显示密码。",
    "警告：Windows が WDA_EXCLUDEFROMCAPTURE を拒否しました — 画面キャプチャ保護が無効なため、パスワード表示をブロックしています。",
];
const T_LBL_FORMAT: L8 = [
    "Format:",
    "Формат:",
    "Format:",
    "Format :",
    "Formato:",
    "Formato:",
    "格式：",
    "形式：",
];
const T_DECRYPT_INFO: L8 = [
    "Auto-detects TFS2 (MAC), compatible TFS1, SendOtherSocials (.ssp / TFS1), and .age.",
    "Автораспознавание TFS2 (MAC), совместимого TFS1, SendOtherSocials (.ssp / TFS1) и .age.",
    "Automatische Erkennung von TFS2 (MAC), kompatiblem TFS1, SendOtherSocials (.ssp / TFS1) und .age.",
    "Détection auto de TFS2 (MAC), TFS1 compatible, SendOtherSocials (.ssp / TFS1) et .age.",
    "Detección automática de TFS2 (MAC), TFS1 compatible, SendOtherSocials (.ssp / TFS1) y .age.",
    "Detecção automática de TFS2 (MAC), TFS1 compatível, SendOtherSocials (.ssp / TFS1) e .age.",
    "自动识别 TFS2 (MAC)、兼容 TFS1、SendOtherSocials (.ssp / TFS1) 与 .age。",
    "TFS2 (MAC)、互換 TFS1、SendOtherSocials (.ssp / TFS1)、.age を自動判別します。",
];
const T_LBL_SOURCE: L8 = [
    "Source (file, folder, or drag & drop here):",
    "Источник (файл, папка или перетащите в окно):",
    "Quelle (Datei, Ordner oder ins Fenster ziehen):",
    "Source (fichier, dossier ou glisser-déposer) :",
    "Origen (archivo, carpeta o arrastrar aquí):",
    "Origem (arquivo, pasta ou arraste para cá):",
    "源路径（文件、文件夹，或拖拽到此窗口）：",
    "ソース（ファイル・フォルダ、またはここへドロップ）：",
];
const T_LBL_DEST: L8 = [
    "Save result to:",
    "Куда сохранить результат:",
    "Zielspeicherort:",
    "Enregistrer le résultat dans :",
    "Guardar resultado en:",
    "Salvar resultado em:",
    "结果保存位置：",
    "保存先：",
];
const T_LBL_PASSWORD: L8 = [
    "Password:",
    "Пароль:",
    "Passwort:",
    "Mot de passe :",
    "Contraseña:",
    "Senha:",
    "密码：",
    "パスワード：",
];
const T_LBL_CONFIRM: L8 = [
    "Confirm:",
    "Подтверждение:",
    "Bestätigung:",
    "Confirmation :",
    "Confirmar:",
    "Confirmar:",
    "确认密码：",
    "確認：",
];
const T_PW_HINT: L8 = [
    "VirtualLock memory • immediate wipe on start, cancel, and close",
    "Память VirtualLock • немедленная очистка при запуске, отмене и закрытии",
    "VirtualLock-Speicher • sofortige Löschung bei Start, Abbruch & Schließen",
    "Mémoire VirtualLock • effacement immédiat au lancement, annulation et fermeture",
    "Memoria VirtualLock • borrado inmediato al iniciar, cancelar y cerrar",
    "Memória VirtualLock • limpeza imediata ao iniciar, cancelar e fechar",
    "VirtualLock 锁页内存 • 启动、取消和关闭时立即擦除",
    "VirtualLock メモリ保護 • 開始・キャンセル・終了時に即時消去",
];
const T_PW_PLACEHOLDER: L8 = [
    "Enter password...",
    "Введите пароль...",
    "Passwort eingeben...",
    "Saisir le mot de passe...",
    "Introducir contraseña...",
    "Digite a senha...",
    "请输入密码...",
    "パスワードを入力...",
];
const T_PW_CONFIRM_PLACEHOLDER: L8 = [
    "Repeat password...",
    "Повторите пароль...",
    "Passwort wiederholen...",
    "Répéter le mot de passe...",
    "Repetir contraseña...",
    "Repita a senha...",
    "再次输入密码...",
    "パスワードを再入力...",
];
const T_BTN_ENCRYPT: L8 = [
    "Encrypt",
    "Зашифровать",
    "Verschlüsseln",
    "Chiffrer",
    "Cifrar",
    "Criptografar",
    "加密",
    "暗号化",
];
const T_BTN_DECRYPT: L8 = [
    "Decrypt",
    "Расшифровать",
    "Entschlüsseln",
    "Déchiffrer",
    "Descifrar",
    "Descriptografar",
    "解密",
    "復号",
];
const T_BTN_FMT_TFS2: L8 = [
    "TFS2 (recommended, MAC)",
    "TFS2 (рекомендуется, с MAC)",
    "TFS2 (empfohlen, MAC)",
    "TFS2 (recommandé, MAC)",
    "TFS2 (recomendado, MAC)",
    "TFS2 (recomendado, MAC)",
    "TFS2（推荐，含 MAC）",
    "TFS2（推奨・MAC付）",
];
const T_BTN_FMT_TFS1: L8 = [
    "TFS1 (legacy, no MAC)",
    "TFS1 (совместимость, без MAC)",
    "TFS1 (Kompatibilität, ohne MAC)",
    "TFS1 (hérité, sans MAC)",
    "TFS1 (compatibilidad, sin MAC)",
    "TFS1 (legado, sem MAC)",
    "TFS1（兼容旧版，无 MAC）",
    "TFS1（互換・MACなし）",
];
const T_SHRED_TOGGLE_LABEL: L8 = [
    "Shred source file after crypto verification",
    "Удалить исходный файл после криптопроверки (шреддер)",
    "Quelldatei nach Kryptoprüfung schreddern",
    "Détruire le fichier source après vérification",
    "Destruir archivo original tras verificación",
    "Destruir arquivo original após verificação",
    "加密校验通过后粉碎源文件",
    "暗号検証後に元ファイルを完全消去",
];
const T_SHRED_CHK_OFF: L8 = [
    "[ ] Shred source file after verification",
    "[ ] Удалить исходный файл после проверки (шреддер)",
    "[ ] Quelldatei nach Prüfung schreddern",
    "[ ] Détruire la source après vérification",
    "[ ] Destruir origen tras verificación",
    "[ ] Destruir origem após verificação",
    "[ ] 校验后粉碎源文件",
    "[ ] 検証後に元ファイルを完全消去",
];
const T_SHRED_CHK_ON: L8 = [
    "[✓] Shred source file after verification",
    "[✓] Удалить исходный файл после проверки (шреддер)",
    "[✓] Quelldatei nach Prüfung schreddern",
    "[✓] Détruire la source après vérification",
    "[✓] Destruir origen tras verificación",
    "[✓] Destruir origem após verificação",
    "[✓] 校验后粉碎源文件",
    "[✓] 検証後に元ファイルを完全消去",
];
const T_BTN_COMPANION: L8 = [
    "SOS Companion",
    "Компаньон SOS",
    "SOS-Begleiter",
    "Compagnon SOS",
    "Asistente SOS",
    "Parceiro SOS",
    "SOS 助手",
    "SOS 連携",
];
const T_BTN_FILE: L8 = [
    "File...",
    "Файл...",
    "Datei...",
    "Fichier...",
    "Archivo...",
    "Arquivo...",
    "文件...",
    "ファイル...",
];
const T_BTN_FOLDER: L8 = [
    "Folder...",
    "Папка...",
    "Ordner...",
    "Dossier...",
    "Carpeta...",
    "Pasta...",
    "文件夹...",
    "フォルダ...",
];
const T_BTN_CHOOSE: L8 = [
    "Choose...",
    "Выбрать...",
    "Wählen...",
    "Choisir...",
    "Elegir...",
    "Escolher...",
    "选择...",
    "選択...",
];
const T_BTN_HIDE: L8 = [
    "Hide",
    "Скрыть",
    "Verbergen",
    "Masquer",
    "Ocultar",
    "Ocultar",
    "隐藏",
    "隠す",
];
const T_BTN_SHOW: L8 = [
    "Show",
    "Показать",
    "Zeigen",
    "Afficher",
    "Mostrar",
    "Mostrar",
    "显示",
    "表示",
];
const T_BTN_EXPLORER_RAM: L8 = [
    "RAM Explorer...",
    "Проводник в RAM...",
    "RAM-Explorer...",
    "Explorateur RAM...",
    "Explorador RAM...",
    "Explorador RAM...",
    "内存资源管理器...",
    "RAM エクスプローラー...",
];
const T_BTN_VIEWER_RAM: L8 = [
    "RAM Viewer...",
    "Просмотр в RAM...",
    "RAM-Ansicht...",
    "Voir en RAM...",
    "Visor en RAM...",
    "Ver na RAM...",
    "内存查看...",
    "RAM 表示...",
];
const T_BTN_CLEAR: L8 = [
    "Clear",
    "Очистить",
    "Leeren",
    "Effacer",
    "Limpiar",
    "Limpar",
    "清除",
    "クリア",
];
const T_BTN_CANCEL: L8 = [
    "Cancel",
    "Отмена",
    "Abbrechen",
    "Annuler",
    "Cancelar",
    "Cancelar",
    "取消",
    "キャンセル",
];

// Status, banner & dialog messages
const T_READY: L8 = [
    "Ready.",
    "Готово к работе.",
    "Bereit.",
    "Prêt.",
    "Listo.",
    "Pronto.",
    "就绪。",
    "準備完了。",
];
const T_INITIAL_BANNER: L8 = [
    "Choose a file or folder, enter a password, and click \"Encrypt\".",
    "Выберите файл или папку, введите пароль и нажмите «Зашифровать».",
    "Datei oder Ordner wählen, Passwort eingeben und auf „Verschlüsseln“ klicken.",
    "Choisissez un fichier ou dossier, saisissez un mot de passe et cliquez sur « Chiffrer ».",
    "Elija un archivo o carpeta, introduzca la contraseña y pulse «Cifrar».",
    "Escolha um arquivo ou pasta, digite a senha e clique em \"Criptografar\".",
    "选择文件或文件夹，输入密码并点击“加密”。",
    "ファイルまたはフォルダを選び、パスワードを入力して「暗号化」をクリックしてください。",
];
const T_MODE_ENC_BANNER: L8 = [
    "Encryption mode (TFS2 with integrity verification by default).",
    "Режим шифрования (по умолчанию TFS2 с проверкой целостности).",
    "Verschlüsselungsmodus (standardmäßig TFS2 mit Integritätsprüfung).",
    "Mode chiffrement (TFS2 avec vérification d'intégrité par défaut).",
    "Modo cifrado (TFS2 con verificación de integridad por defecto).",
    "Modo criptografia (TFS2 com verificação de integridade por padrão).",
    "加密模式（默认使用含完整性校验的 TFS2）。",
    "暗号化モード（既定で整合性検証付き TFS2 を使用）。",
];
const T_MODE_DEC_BANNER: L8 = [
    "Decryption mode (TFS2 / TFS1 format is detected automatically).",
    "Режим расшифровки (формат TFS2 / TFS1 определяется автоматически).",
    "Entschlüsselungsmodus (TFS2 / TFS1 wird automatisch erkannt).",
    "Mode déchiffrement (détection automatique du format TFS2 / TFS1).",
    "Modo descifrado (el formato TFS2 / TFS1 se detecta automáticamente).",
    "Modo descriptografia (formato TFS2 / TFS1 detectado automaticamente).",
    "解密模式（自动识别 TFS2 / TFS1 格式）。",
    "復号モード（TFS2 / TFS1 形式を自動判別します）。",
];
const T_FMT_TFS2_BANNER: L8 = [
    "Selected TFS2 (HMAC-SHA256) — recommended format for cloud backups.",
    "Выбран формат TFS2 (HMAC-SHA256) — рекомендуемый формат для облачных бэкапов.",
    "TFS2 (HMAC-SHA256) gewählt — empfohlenes Format für Cloud-Backups.",
    "Format TFS2 (HMAC-SHA256) sélectionné — recommandé pour les sauvegardes cloud.",
    "Formato TFS2 (HMAC-SHA256) seleccionado — recomendado para copias en la nube.",
    "Formato TFS2 (HMAC-SHA256) selecionado — recomendado para backups na nuvem.",
    "已选择 TFS2（HMAC-SHA256）— 推荐用于云端备份。",
    "TFS2（HMAC-SHA256）を選択しました — クラウドバックアップ推奨形式です。",
];
const T_FMT_TFS1_BANNER: L8 = [
    "Warning: legacy TFS1 compatibility mode lacks a MAC integrity tag and does not verify password correctness on decryption.",
    "Внимание: режим совместимости TFS1 не содержит MAC-тега целостности и не проверяет правильность пароля при расшифровке.",
    "Warnung: Der TFS1-Kompatibilitätsmodus enthält kein MAC-Tag und prüft das Passwort beim Entschlüsseln nicht.",
    "Attention : le mode compatible TFS1 n'a pas de balise MAC et ne vérifie pas le mot de passe au déchiffrement.",
    "Atención: el modo compatible TFS1 no incluye etiqueta MAC y no verifica la contraseña al descifrar.",
    "Atenção: o modo compatível TFS1 não possui tag MAC e não verifica a senha na descriptografia.",
    "警告：TFS1 兼容模式不含 MAC 完整性标签，解密时不校验密码是否正确。",
    "警告：TFS1 互換モードには MAC 整合性タグがなく、復号時にパスワードの正しさを検証しません。",
];
const T_SHRED_ON_BANNER: L8 = [
    "Warning: after cryptographic verification, the source file will be permanently shredded (bypassing Recycle Bin). Explicit confirmation is required before start.",
    "Внимание: после криптографической проверки исходный файл будет безвозвратно удалён шреддером (мимо Корзины). Перед запуском потребуется подтверждение.",
    "Warnung: Nach der kryptografischen Prüfung wird die Quelldatei dauerhaft geschreddert (ohne Papierkorb). Vor dem Start ist eine Bestätigung erforderlich.",
    "Attention : après vérification cryptographique, le fichier source sera définitivement détruit (hors Corbeille). Confirmation requise avant lancement.",
    "Atención: tras la verificación criptográfica, el archivo original se destruirá de forma irreversible (sin Papelera). Se pedirá confirmación antes de iniciar.",
    "Atenção: após a verificação criptográfica, o arquivo original será destruído permanentemente (sem Lixeira). Confirmação exigida antes de iniciar.",
    "警告：加密校验通过后，源文件将被永久粉碎（不进回收站）。启动前需要再次确认。",
    "警告：暗号検証後に元ファイルは完全消去されます（ごみ箱経由なし）。開始前に確認が必要です。",
];
const T_SHRED_OFF_BANNER: L8 = [
    "Post-verification source shredding disabled (source will be kept).",
    "Удаление исходного файла после проверки отключено (исходник сохранится).",
    "Schreddern der Quelldatei nach Prüfung deaktiviert (Original bleibt erhalten).",
    "Destruction de la source après vérification désactivée (source conservée).",
    "Destrucción del origen tras verificación desactivada (se conservará el original).",
    "Destruição da origem após verificação desativada (original será mantido).",
    "已关闭校验后粉碎源文件（保留原文件）。",
    "検証後の元ファイル完全消去をオフにしました（元ファイルは保持されます）。",
];
const T_REVEAL_BLOCKED: L8 = [
    "Password reveal blocked: screen capture protection (WDA_EXCLUDEFROMCAPTURE) is inactive.",
    "Показ пароля заблокирован: защита от снимков экрана (WDA_EXCLUDEFROMCAPTURE) не активна.",
    "Passwortanzeige gesperrt: Bildschirmschutz (WDA_EXCLUDEFROMCAPTURE) ist nicht aktiv.",
    "Affichage du mot de passe bloqué : la protection anti-capture (WDA_EXCLUDEFROMCAPTURE) est inactive.",
    "Mostrar contraseña bloqueado: la protección de captura (WDA_EXCLUDEFROMCAPTURE) está inactiva.",
    "Exibição de senha bloqueada: proteção contra captura (WDA_EXCLUDEFROMCAPTURE) inativa.",
    "已禁止显示密码：防截屏保护（WDA_EXCLUDEFROMCAPTURE）未激活。",
    "パスワード表示がブロックされました：画面キャプチャ保護（WDA_EXCLUDEFROMCAPTURE）が無効です。",
];
const T_DLG_PICK_SRC_FILE: L8 = [
    "Select source file",
    "Выберите исходный файл",
    "Quelldatei auswählen",
    "Sélectionner le fichier source",
    "Seleccionar archivo de origen",
    "Selecionar arquivo de origem",
    "选择源文件",
    "ソースファイルを選択",
];
const T_DLG_PICK_SRC_DIR: L8 = [
    "Select source folder",
    "Выберите исходную папку",
    "Quellordner auswählen",
    "Sélectionner le dossier source",
    "Seleccionar carpeta de origen",
    "Selecionar pasta de origem",
    "选择源文件夹",
    "ソースフォルダを選択",
];
const T_DLG_PICK_DST_DIR: L8 = [
    "Select destination folder",
    "Выберите папку назначения",
    "Zielordner auswählen",
    "Sélectionner le dossier de destination",
    "Seleccionar carpeta de destino",
    "Selecionar pasta de destino",
    "选择目标文件夹",
    "保存先フォルダを選択",
];
const T_DLG_PICK_DST_FILE: L8 = [
    "Save file as",
    "Куда сохранить файл",
    "Datei speichern unter",
    "Enregistrer le fichier sous",
    "Guardar archivo como",
    "Salvar arquivo como",
    "保存文件位置",
    "ファイルの保存先",
];
const T_PREFLIGHT_SPAWN_ERR_PROG: L8 = [
    "Failed to start folder verification.",
    "Не удалось запустить проверку папки.",
    "Ordnerprüfung konnte nicht gestartet werden.",
    "Impossible de démarrer la vérification du dossier.",
    "No se pudo iniciar la comprobación de la carpeta.",
    "Não foi possível iniciar a verificação da pasta.",
    "无法启动文件夹检查。",
    "フォルダ検証を開始できませんでした。",
];
const T_PREFLIGHT_SPAWN_ERR: L8 = [
    "Failed to create verification worker thread (OS resource limit). Try again.",
    "Не удалось создать рабочий поток проверки (ограничение ресурсов ОС). Повторите попытку.",
    "Prüf-Thread konnte nicht erstellt werden (OS-Ressourcenlimit). Bitte erneut versuchen.",
    "Impossible de créer le thread de vérification (limite système). Réessayez.",
    "No se pudo crear el hilo de verificación (límite del sistema). Inténtelo de nuevo.",
    "Não foi possível criar a thread de verificação (limite do sistema). Tente novamente.",
    "无法创建检查工作线程（系统资源受限）。请重试。",
    "検証ワーカースレッドの作成に失敗しました（OS リソース上限）。再試行してください。",
];
const T_PREFLIGHT_PROG: L8 = [
    "Checking destination folder...",
    "Проверка папки назначения...",
    "Zielordner wird geprüft...",
    "Vérification du dossier cible...",
    "Comprobando carpeta de destino...",
    "Verificando pasta de destino...",
    "正在检查目标文件夹...",
    "保存先フォルダを確認中...",
];
const T_PREFLIGHT_BANNER: L8 = [
    "Scanning directory tree before launch...",
    "Сканирование структуры каталогов перед запуском...",
    "Verzeichnisstruktur wird vor dem Start gescannt...",
    "Analyse de l'arborescence avant lancement...",
    "Escaneando estructura de directorios antes de iniciar...",
    "Verificando estrutura de diretórios antes de iniciar...",
    "启动前正在扫描目录结构...",
    "開始前にディレクトリ構造をスキャン中...",
];
const T_OP_CANCELLED_PROG: L8 = [
    "Operation cancelled.",
    "Операция отменена.",
    "Vorgang abgebrochen.",
    "Opération annulée.",
    "Operación cancelada.",
    "Operação cancelada.",
    "操作已取消。",
    "操作がキャンセルされました。",
];
const T_PREFLIGHT_NO_RES_PROG: L8 = [
    "Folder check finished without a result.",
    "Проверка папки завершилась без результата.",
    "Ordnerprüfung wurde ohne Ergebnis beendet.",
    "La vérification du dossier s'est terminée sans résultat.",
    "La comprobación de la carpeta terminó sin resultado.",
    "A verificação da pasta terminou sem resultado.",
    "文件夹检查结束但未返回结果。",
    "フォルダ確認が結果なしで終了しました。",
];
const T_PREFLIGHT_NO_RES_BANNER: L8 = [
    "Could not complete destination folder verification.",
    "Не удалось завершить проверку папки назначения.",
    "Prüfung des Zielordners konnte nicht abgeschlossen werden.",
    "Impossible de terminer la vérification du dossier cible.",
    "No se pudo completar la comprobación de la carpeta de destino.",
    "Não foi possível concluir a verificação da pasta de destino.",
    "无法完成目标文件夹检查。",
    "保存先フォルダの検証を完了できませんでした。",
];
const T_DLG_SHRED_TITLE: L8 = [
    "Confirm source file shredding",
    "Подтверждение удаления исходного файла",
    "Löschen der Quelldatei bestätigen",
    "Confirmer la destruction de la source",
    "Confirmar destrucción del archivo original",
    "Confirmar destruição do arquivo original",
    "确认粉碎源文件",
    "元ファイルの完全消去を確認",
];
const T_SHRED_DECLINED: L8 = [
    "Operation not started: source file shredding was not confirmed.",
    "Операция не запущена: удаление исходного файла не подтверждено.",
    "Vorgang nicht gestartet: Schreddern der Quelldatei nicht bestätigt.",
    "Opération non lancée : destruction de la source non confirmée.",
    "Operación no iniciada: no se confirmó la destrucción del origen.",
    "Operação não iniciada: destruição da origem não confirmada.",
    "未启动操作：未确认粉碎源文件。",
    "操作を開始しませんでした：元ファイルの完全消去が確認されませんでした。",
];
const T_DLG_OVERWRITE_TITLE: L8 = [
    "Confirm overwrite",
    "Подтверждение перезаписи",
    "Überschreiben bestätigen",
    "Confirmer le remplacement",
    "Confirmar sobrescritura",
    "Confirmar sobrescrita",
    "确认覆盖",
    "上書きの確認",
];
const T_OVERWRITE_DECLINED: L8 = [
    "Operation not started: overwriting existing files was cancelled.",
    "Операция не запущена: перезапись существующих файлов отменена.",
    "Vorgang nicht gestartet: Überschreiben vorhandener Dateien abgebrochen.",
    "Opération non lancée : remplacement des fichiers existants annulé.",
    "Operación no iniciada: se canceló la sobrescritura de archivos existentes.",
    "Operação não iniciada: sobrescrita de arquivos existentes cancelada.",
    "未启动操作：已取消覆盖现有文件。",
    "操作を開始しませんでした：既存ファイルの上書きがキャンセルされました。",
];
const T_PW_CLEARED_DURING_CONFIRM: L8 = [
    "Password was cleared during confirmation. Please enter the password again.",
    "Пароль был очищен во время подтверждения. Введите пароль повторно.",
    "Das Passwort wurde während der Bestätigung gelöscht. Bitte erneut eingeben.",
    "Le mot de passe a été effacé pendant la confirmation. Veuillez le ressaisir.",
    "La contraseña se borró durante la confirmación. Introdúzcala de nuevo.",
    "A senha foi limpa durante a confirmação. Digite a senha novamente.",
    "确认期间密码已被清除，请重新输入密码。",
    "確認中にパスワードが消去されました。再度入力してください。",
];
const T_DLG_LEGACY_TFS1_TITLE: L8 = [
    "Legacy TFS1 format without MAC",
    "Устаревший формат TFS1 без MAC",
    "Veraltetes TFS1-Format ohne MAC",
    "Format TFS1 hérité sans MAC",
    "Formato TFS1 heredado sin MAC",
    "Formato TFS1 legado sem MAC",
    "无 MAC 的旧版 TFS1 格式",
    "MAC なしのレガシー TFS1 形式",
];
const T_DLG_LEGACY_TFS1_BODY: L8 = [
    "Source contains a legacy TFS1 container without MAC integrity verification (byte tampering is not detected).\n\nContinue decrypting without MAC authentication?",
    "Источник содержит устаревший контейнер TFS1 без проверки целостности MAC (подмена байтов не обнаруживается).\n\nПродолжить расшифровку без MAC-аутентификации?",
    "Die Quelle enthält einen veralteten TFS1-Container ohne MAC-Integritätsprüfung (Manipulationen werden nicht erkannt).\n\nEntschlüsselung ohne MAC-Authentifizierung fortsetzen?",
    "La source contient un conteneur TFS1 hérité sans vérification MAC (les altérations ne sont pas détectées).\n\nPoursuivre le déchiffrement sans authentification MAC ?",
    "El origen contiene un contenedor TFS1 heredado sin verificación MAC (no se detectan alteraciones).\n\n¿Continuar descifrando sin autenticación MAC?",
    "A origem contém um contêiner TFS1 legado sem verificação MAC (adulterações não são detectadas).\n\nContinuar descriptografando sem autenticação MAC?",
    "源包含不含 MAC 完整性校验的旧版 TFS1 容器（无法检测字节篡改）。\n\n是否继续在无 MAC 认证的情况下解密？",
    "ソースに MAC 整合性検証のないレガシー TFS1 コンテナが含まれています（改ざんを検知できません）。\n\nMAC 認証なしで復号を続行しますか？",
];
const T_LEGACY_TFS1_DECLINED: L8 = [
    "Operation not started: decryption of legacy TFS1 without MAC was cancelled.",
    "Операция не запущена: расшифровка устаревшего формата TFS1 без MAC отменена.",
    "Vorgang nicht gestartet: Entschlüsselung von veraltetem TFS1 ohne MAC abgebrochen.",
    "Opération non lancée : déchiffrement du format TFS1 sans MAC annulé.",
    "Operación no iniciada: se canceló el descifrado de TFS1 heredado sin MAC.",
    "Operação não iniciada: descriptografia do TFS1 legado sem MAC cancelada.",
    "未启动操作：已取消解密无 MAC 的旧版 TFS1。",
    "操作を開始しませんでした：MAC なしレガシー TFS1 の復号をキャンセルしました。",
];
const T_WORKER_SPAWN_ERR_PROG: L8 = [
    "Failed to start worker thread.",
    "Не удалось запустить рабочий поток.",
    "Arbeits-Thread konnte nicht gestartet werden.",
    "Impossible de démarrer le thread de travail.",
    "No se pudo iniciar el hilo de trabajo.",
    "Não foi possível iniciar a thread de trabalho.",
    "无法启动工作线程。",
    "ワーカースレッドを起動できませんでした。",
];
const T_WORKER_SPAWN_ERR: L8 = [
    "Failed to create processing worker thread (OS resource limit). Try again.",
    "Не удалось создать рабочий поток обработки (ограничение ресурсов ОС). Повторите попытку.",
    "Verarbeitungs-Thread konnte nicht erstellt werden (OS-Ressourcenlimit). Erneut versuchen.",
    "Impossible de créer le thread de traitement (limite système). Réessayez.",
    "No se pudo crear el hilo de procesamiento (límite del sistema). Inténtelo de nuevo.",
    "Não foi possível criar a thread de processamento (limite do sistema). Tente novamente.",
    "无法创建处理工作线程（系统资源受限）。请重试。",
    "処理スレッドの作成に失敗しました（OS リソース上限）。再試行してください。",
];
const T_KDF_PROG: L8 = [
    "Deriving key (PBKDF2-SHA256)...",
    "Выполняется выработка ключа (PBKDF2-SHA256)...",
    "Schlüsselableitung läuft (PBKDF2-SHA256)...",
    "Dérivation de la clé (PBKDF2-SHA256)...",
    "Derivando clave (PBKDF2-SHA256)...",
    "Derivando chave (PBKDF2-SHA256)...",
    "正在派生密钥（PBKDF2-SHA256）...",
    "鍵を導出中（PBKDF2-SHA256）...",
];
const T_RUNNING_ENC: L8 = [
    "Encrypting...",
    "Идёт шифрование...",
    "Verschlüsselung läuft...",
    "Chiffrement en cours...",
    "Cifrando...",
    "Criptografando...",
    "正在加密...",
    "暗号化中...",
];
const T_RUNNING_DEC: L8 = [
    "Decrypting...",
    "Идёт расшифровка...",
    "Entschlüsselung läuft...",
    "Déchiffrement en cours...",
    "Descifrando...",
    "Descriptografando...",
    "正在解密...",
    "復号中...",
];
const T_CANCELLING: L8 = [
    "Cancelling operation... Finishing and cleaning up temporary files.",
    "Отмена операции... Завершение и очистка временных файлов.",
    "Vorgang wird abgebrochen... Temporäre Dateien werden bereinigt.",
    "Annulation en cours... Nettoyage des fichiers temporaires.",
    "Cancelando operación... Limpiando archivos temporales.",
    "Cancelando operação... Limpando arquivos temporários.",
    "正在取消操作... 正在结束并清理临时文件。",
    "操作をキャンセル中... 一時ファイルを削除しています。",
];
const T_OP_ERROR_PROG: L8 = [
    "Operation stopped with an error.",
    "Операция прервана с ошибкой.",
    "Vorgang mit Fehler abgebrochen.",
    "Opération interrompue avec erreur.",
    "Operación detenida con error.",
    "Operação interrompida com erro.",
    "操作因错误而中止。",
    "エラーにより操作を中断しました。",
];
const T_WORKER_NO_RES_PROG: L8 = [
    "Worker thread exited without a result.",
    "Рабочий поток завершился без результата.",
    "Arbeits-Thread wurde ohne Ergebnis beendet.",
    "Le thread de travail s'est arrêté sans résultat.",
    "El hilo de trabajo terminó sin resultado.",
    "A thread de trabalho terminou sem resultado.",
    "工作线程结束但未返回结果。",
    "ワーカースレッドが結果なしで終了しました。",
];
const T_WORKER_NO_RES_BANNER: L8 = [
    "Could not obtain operation result.",
    "Не удалось получить результат операции.",
    "Vorgangsergebnis konnte nicht abgerufen werden.",
    "Impossible d'obtenir le résultat de l'opération.",
    "No se pudo obtener el resultado de la operación.",
    "Não foi possível obter o resultado da operação.",
    "无法获取操作结果。",
    "操作結果を取得できませんでした。",
];
const T_CLEAR_CLIP_BUSY: L8 = [
    "Fields, session keys, and windows were cleared, but the clipboard is busy — press \"Clear\" (Ctrl+Shift+Delete) again to wipe the clipboard.",
    "Поля, ключи сессии и окна очищены, но буфер обмена занят другой программой — повторите «Очистить» (Ctrl+Shift+Delete) для очистки буфера.",
    "Felder, Sitzungsschlüssel und Fenster wurden geleert, aber die Zwischenablage ist belegt — drücken Sie „Leeren“ (Strg+Umschalt+Entf) erneut.",
    "Champs, clés de session et fenêtres effacés, mais le presse-papiers est occupé — relancez « Effacer » (Ctrl+Maj+Suppr).",
    "Campos, claves y ventanas limpiados, pero el portapapeles está ocupado — repita «Limpiar» (Ctrl+Mayús+Supr).",
    "Campos, chaves e janelas limpos, mas a área de transferência está ocupada — repita \"Limpar\" (Ctrl+Shift+Delete).",
    "表单、会话密钥与窗口已清空，但剪贴板正被其他程序占用 — 请再按“清除”(Ctrl+Shift+Delete) 清空剪贴板。",
    "入力欄・セッション鍵・ウィンドウを消去しましたが、クリップボードが使用中です — 「クリア」(Ctrl+Shift+Delete) を再実行してください。",
];
const T_CLEAR_DONE: L8 = [
    "Done. Fields, session keys, child windows, and clipboard were cleared.",
    "Готово. Поля, ключи сессии, окна и буфер обмена очищены.",
    "Fertig. Felder, Sitzungsschlüssel, Fenster und Zwischenablage wurden geleert.",
    "Terminé. Champs, clés de session, fenêtres et presse-papiers effacés.",
    "Listo. Campos, claves de sesión, ventanas y portapapeles limpiados.",
    "Pronto. Campos, chaves de sessão, janelas e área de transferência limpos.",
    "完成。所有输入、会话密钥、子窗口和剪贴板均已清空。",
    "完了。入力欄、セッション鍵、子ウィンドウ、クリップボードを消去しました。",
];
const T_CLOSE_COMP_DIALOG_FIRST: L8 = [
    "Close the active dialog in the SendOtherSocials Companion window first.",
    "Сначала закройте активный диалог в окне компаньона SendOtherSocials.",
    "Schließen Sie zuerst den aktiven Dialog im SendOtherSocials-Begleiter.",
    "Fermez d'abord la boîte de dialogue active dans le compagnon SendOtherSocials.",
    "Cierre primero el diálogo activo en la ventana del asistente SendOtherSocials.",
    "Feche primeiro o diálogo ativo na janela do parceiro SendOtherSocials.",
    "请先关闭 SendOtherSocials 助手窗口中的活动对话框。",
    "先に SendOtherSocials 連携ウィンドウのアクティブなダイアログを閉じてください。",
];
const T_PICK_SRC_FOR_RAM: L8 = [
    "Choose an encrypted file, archive, or folder in \"Source\" to open in RAM.",
    "Выберите зашифрованный файл, архив или папку в поле «Источник», чтобы открыть в RAM.",
    "Wählen Sie eine verschlüsselte Datei, ein Archiv oder einen Ordner unter „Quelle“ für die RAM-Ansicht.",
    "Sélectionnez un fichier chiffré, une archive ou un dossier dans « Source » pour l'ouvrir en RAM.",
    "Elija un archivo cifrado, archivo comprimido o carpeta en «Origen» para abrir en RAM.",
    "Escolha um arquivo criptografado, arquivo compactado ou pasta em \"Origem\" para abrir na RAM.",
    "请在“源路径”中选择加密文件、归档或文件夹以在 RAM 中打开。",
    "RAM で開くには「ソース」欄で暗号化ファイル、アーカイブ、またはフォルダを選択してください。",
];
const T_SRC_NOT_FOUND: L8 = [
    "The specified source path was not found on disk.",
    "Указанный исходный путь не найден на диске.",
    "Der angegebene Quellpfad wurde auf dem Datenträger nicht gefunden.",
    "Le chemin source indiqué est introuvable sur le disque.",
    "La ruta de origen indicada no se encontró en el disco.",
    "O caminho de origem informado não foi encontrado no disco.",
    "磁盘上未找到指定的源路径。",
    "指定されたソースパスがディスク上に見つかりません。",
];
const T_ENTER_PW_FOR_VIEWER: L8 = [
    "Enter the password before opening the file in Secure Viewer (0 bytes on disk).",
    "Введите пароль перед открытием файла в защищённом просмотрщике (0 байт на диске).",
    "Geben Sie das Passwort ein, bevor Sie die Datei im sicheren Betrachter öffnen (0 Bytes auf Datenträger).",
    "Saisissez le mot de passe avant d'ouvrir le fichier dans la visionneuse sécurisée (0 octet sur disque).",
    "Introduzca la contraseña antes de abrir el archivo en el visor seguro (0 bytes en disco).",
    "Digite a senha antes de abrir o arquivo no visualizador seguro (0 bytes no disco).",
    "在安全查看器中打开文件前请先输入密码（磁盘写入 0 字节）。",
    "安全ビューアーでファイルを開く前にパスワードを入力してください（ディスク書き込み 0 バイト）。",
];
const T_PW_TRUNCATED: L8 = [
    "Warning: pasted password exceeded the 4096-byte maximum and was truncated.",
    "Внимание: вставленный пароль превышает максимальный размер 4096 байт и был обрезан.",
    "Warnung: Das eingefügte Passwort überschritt das Limit von 4096 Bytes und wurde gekürzt.",
    "Attention : le mot de passe collé dépassait la limite de 4096 octets et a été tronqué.",
    "Atención: la contraseña pegada superó el máximo de 4096 bytes y fue truncada.",
    "Atenção: a senha colada excedeu o máximo de 4096 bytes e foi truncada.",
    "警告：粘贴的密码超过 4096 字节上限，已被截断。",
    "警告：貼り付けたパスワードが上限 4096 バイトを超えたため切り詰められました。",
];
const T_LOCK_SESSION_PROG: L8 = [
    "Operation aborted due to Windows session lock.",
    "Операция прервана блокировкой сеанса Windows.",
    "Vorgang durch Windows-Sitzungssperre abgebrochen.",
    "Opération interrompue par le verrouillage de session Windows.",
    "Operación interrumpida por bloqueo de sesión de Windows.",
    "Operação interrompida pelo bloqueio de sessão do Windows.",
    "因 Windows 会话锁定，操作已中止。",
    "Windows セッションのロックにより操作を中断しました。",
];
const T_LOCK_SESSION_BANNER: L8 = [
    "Windows session locked: passwords, PQ keys, clipboard, and child windows were wiped in RAM.",
    "Сеанс Windows заблокирован: пароли, ключи PQ, буфер обмена и дочерние окна очищены в RAM.",
    "Windows-Sitzung gesperrt: Passwörter, PQ-Schlüssel, Zwischenablage und Unterfenster im RAM gelöscht.",
    "Session Windows verrouillée : mots de passe, clés PQ, presse-papiers et fenêtres effacés en RAM.",
    "Sesión de Windows bloqueada: contraseñas, claves PQ, portapapeles y ventanas limpiados en RAM.",
    "Sessão do Windows bloqueada: senhas, chaves PQ, área de transferência e janelas limpas na RAM.",
    "Windows 会话已锁定：密码、PQ 密钥、剪贴板和子窗口已在 RAM 中擦除。",
    "Windows セッションがロックされました：パスワード、PQ 鍵、クリップボード、子ウィンドウを RAM から消去しました。",
];
const T_IDLE_ALL: L8 = [
    "Idle auto-lock (5 min): passwords, PQ keys, and protected clipboard were wiped in RAM.",
    "Автоблокировка по простою (5 мин): пароли, ключи PQ и защищённый буфер обмена очищены в RAM.",
    "Inaktivitäts-Sperre (5 Min.): Passwörter, PQ-Schlüssel und geschützte Zwischenablage im RAM gelöscht.",
    "Verrouillage d'inactivité (5 min) : mots de passe, clés PQ et presse-papiers protégé effacés en RAM.",
    "Bloqueo por inactividad (5 min): contraseñas, claves PQ y portapapeles protegido borrados en RAM.",
    "Bloqueio por inatividade (5 min): senhas, chaves PQ e área de transferência protegida limpas na RAM.",
    "空闲自动锁定（5 分钟）：密码、PQ 密钥与受保护剪贴板已在 RAM 中擦除。",
    "無操作自動ロック（5分）：パスワード、PQ 鍵、保護クリップボードを RAM から消去しました。",
];
const T_IDLE_PW: L8 = [
    "Idle auto-lock (5 min): main window password fields were wiped in RAM.",
    "Автоблокировка по простою (5 мин): поля пароля главного окна очищены в RAM.",
    "Inaktivitäts-Sperre (5 Min.): Passwortfelder des Hauptfensters im RAM gelöscht.",
    "Verrouillage d'inactivité (5 min) : champs mot de passe de la fenêtre principale effacés en RAM.",
    "Bloqueo por inactividad (5 min): campos de contraseña de la ventana principal borrados en RAM.",
    "Bloqueio por inatividade (5 min): campos de senha da janela principal limpos na RAM.",
    "空闲自动锁定（5 分钟）：主窗口密码栏已在 RAM 中擦除。",
    "無操作自動ロック（5分）：メイン画面のパスワード欄を RAM から消去しました。",
];
const T_IDLE_PQ: L8 = [
    "Idle auto-lock (5 min): PQ keys and protected clipboard were wiped in RAM.",
    "Автоблокировка по простою (5 мин): ключи PQ и защищённый буфер обмена очищены в RAM.",
    "Inaktivitäts-Sperre (5 Min.): PQ-Schlüssel und geschützte Zwischenablage im RAM gelöscht.",
    "Verrouillage d'inactivité (5 min) : clés PQ et presse-papiers protégé effacés en RAM.",
    "Bloqueo por inactividad (5 min): claves PQ y portapapeles protegido borrados en RAM.",
    "Bloqueio por inatividade (5 min): chaves PQ e área de transferência protegida limpas na RAM.",
    "空闲自动锁定（5 分钟）：PQ 密钥与受保护剪贴板已在 RAM 中擦除。",
    "無操作自動ロック（5分）：PQ 鍵と保護クリップボードを RAM から消去しました。",
];

#[must_use]
pub const fn subtitle(lang: Lang) -> &'static str {
    pick(lang, T_SUBTITLE)
}
#[must_use]
pub const fn badge_wda(active: bool, lang: Lang) -> &'static str {
    if active {
        pick(lang, T_BADGE_WDA_ON)
    } else {
        pick(lang, T_BADGE_WDA_OFF)
    }
}
#[must_use]
pub const fn wda_failed_banner(lang: Lang) -> &'static str {
    pick(lang, T_WDA_FAILED_BANNER)
}
#[must_use]
pub const fn lbl_format(lang: Lang) -> &'static str {
    pick(lang, T_LBL_FORMAT)
}
#[must_use]
pub const fn decrypt_info(lang: Lang) -> &'static str {
    pick(lang, T_DECRYPT_INFO)
}
#[must_use]
pub const fn lbl_source(lang: Lang) -> &'static str {
    pick(lang, T_LBL_SOURCE)
}
#[must_use]
pub const fn lbl_dest(lang: Lang) -> &'static str {
    pick(lang, T_LBL_DEST)
}
#[must_use]
pub const fn lbl_password(lang: Lang) -> &'static str {
    pick(lang, T_LBL_PASSWORD)
}
#[must_use]
pub const fn lbl_confirm(lang: Lang) -> &'static str {
    pick(lang, T_LBL_CONFIRM)
}
#[must_use]
pub const fn pw_hint(lang: Lang) -> &'static str {
    pick(lang, T_PW_HINT)
}
#[must_use]
pub const fn pw_placeholder(lang: Lang) -> &'static str {
    pick(lang, T_PW_PLACEHOLDER)
}
#[must_use]
pub const fn pw_confirm_placeholder(lang: Lang) -> &'static str {
    pick(lang, T_PW_CONFIRM_PLACEHOLDER)
}
#[must_use]
pub const fn btn_mode(mode: OperationMode, lang: Lang) -> &'static str {
    match mode {
        OperationMode::Encrypt => pick(lang, T_BTN_ENCRYPT),
        OperationMode::Decrypt => pick(lang, T_BTN_DECRYPT),
    }
}
#[must_use]
pub const fn btn_format(fmt: FileFormat, lang: Lang) -> &'static str {
    match fmt {
        FileFormat::Tfs2 => pick(lang, T_BTN_FMT_TFS2),
        FileFormat::Tfs1 => pick(lang, T_BTN_FMT_TFS1),
    }
}
#[must_use]
pub const fn shred_toggle_label(lang: Lang) -> &'static str {
    pick(lang, T_SHRED_TOGGLE_LABEL)
}
#[must_use]
pub const fn shred_checkbox_text(enabled: bool, lang: Lang) -> &'static str {
    if enabled {
        pick(lang, T_SHRED_CHK_ON)
    } else {
        pick(lang, T_SHRED_CHK_OFF)
    }
}
#[must_use]
pub const fn btn_companion(lang: Lang) -> &'static str {
    pick(lang, T_BTN_COMPANION)
}
#[must_use]
pub const fn btn_file(lang: Lang) -> &'static str {
    pick(lang, T_BTN_FILE)
}
#[must_use]
pub const fn btn_folder(lang: Lang) -> &'static str {
    pick(lang, T_BTN_FOLDER)
}
#[must_use]
pub const fn btn_choose(lang: Lang) -> &'static str {
    pick(lang, T_BTN_CHOOSE)
}
#[must_use]
pub const fn btn_toggle_pw(revealed: bool, lang: Lang) -> &'static str {
    if revealed {
        pick(lang, T_BTN_HIDE)
    } else {
        pick(lang, T_BTN_SHOW)
    }
}
#[must_use]
pub const fn btn_ram_open(is_explorer: bool, lang: Lang) -> &'static str {
    if is_explorer {
        pick(lang, T_BTN_EXPLORER_RAM)
    } else {
        pick(lang, T_BTN_VIEWER_RAM)
    }
}
#[must_use]
pub const fn btn_clear(lang: Lang) -> &'static str {
    pick(lang, T_BTN_CLEAR)
}
#[must_use]
pub const fn btn_cancel(lang: Lang) -> &'static str {
    pick(lang, T_BTN_CANCEL)
}
#[must_use]
pub const fn ready_text(lang: Lang) -> &'static str {
    pick(lang, T_READY)
}
#[must_use]
pub const fn initial_banner(lang: Lang) -> &'static str {
    pick(lang, T_INITIAL_BANNER)
}
#[must_use]
pub const fn mode_banner(mode: OperationMode, lang: Lang) -> &'static str {
    match mode {
        OperationMode::Encrypt => pick(lang, T_MODE_ENC_BANNER),
        OperationMode::Decrypt => pick(lang, T_MODE_DEC_BANNER),
    }
}
#[must_use]
pub const fn format_banner(fmt: FileFormat, lang: Lang) -> &'static str {
    match fmt {
        FileFormat::Tfs2 => pick(lang, T_FMT_TFS2_BANNER),
        FileFormat::Tfs1 => pick(lang, T_FMT_TFS1_BANNER),
    }
}
#[must_use]
pub const fn shred_toggled_banner(enabled: bool, lang: Lang) -> &'static str {
    if enabled {
        pick(lang, T_SHRED_ON_BANNER)
    } else {
        pick(lang, T_SHRED_OFF_BANNER)
    }
}
#[must_use]
pub const fn reveal_blocked_banner(lang: Lang) -> &'static str {
    pick(lang, T_REVEAL_BLOCKED)
}
#[must_use]
pub const fn dlg_pick_src_file(lang: Lang) -> &'static str {
    pick(lang, T_DLG_PICK_SRC_FILE)
}
#[must_use]
pub const fn dlg_pick_src_dir(lang: Lang) -> &'static str {
    pick(lang, T_DLG_PICK_SRC_DIR)
}
#[must_use]
pub const fn dlg_pick_dst_dir(lang: Lang) -> &'static str {
    pick(lang, T_DLG_PICK_DST_DIR)
}
#[must_use]
pub const fn dlg_pick_dst_file(lang: Lang) -> &'static str {
    pick(lang, T_DLG_PICK_DST_FILE)
}
#[must_use]
pub const fn preflight_spawn_err_prog(lang: Lang) -> &'static str {
    pick(lang, T_PREFLIGHT_SPAWN_ERR_PROG)
}
#[must_use]
pub const fn preflight_spawn_err(lang: Lang) -> &'static str {
    pick(lang, T_PREFLIGHT_SPAWN_ERR)
}
#[must_use]
pub const fn preflight_prog(lang: Lang) -> &'static str {
    pick(lang, T_PREFLIGHT_PROG)
}
#[must_use]
pub const fn preflight_banner(lang: Lang) -> &'static str {
    pick(lang, T_PREFLIGHT_BANNER)
}
#[must_use]
pub const fn op_cancelled_prog(lang: Lang) -> &'static str {
    pick(lang, T_OP_CANCELLED_PROG)
}
#[must_use]
pub const fn preflight_no_res_prog(lang: Lang) -> &'static str {
    pick(lang, T_PREFLIGHT_NO_RES_PROG)
}
#[must_use]
pub const fn preflight_no_res_banner(lang: Lang) -> &'static str {
    pick(lang, T_PREFLIGHT_NO_RES_BANNER)
}
#[must_use]
pub const fn dlg_shred_title(lang: Lang) -> &'static str {
    pick(lang, T_DLG_SHRED_TITLE)
}
#[must_use]
pub const fn shred_declined_banner(lang: Lang) -> &'static str {
    pick(lang, T_SHRED_DECLINED)
}
#[must_use]
pub const fn dlg_overwrite_title(lang: Lang) -> &'static str {
    pick(lang, T_DLG_OVERWRITE_TITLE)
}
#[must_use]
pub const fn overwrite_declined_banner(lang: Lang) -> &'static str {
    pick(lang, T_OVERWRITE_DECLINED)
}
#[must_use]
pub const fn pw_cleared_during_confirm(lang: Lang) -> &'static str {
    pick(lang, T_PW_CLEARED_DURING_CONFIRM)
}
#[must_use]
pub const fn dlg_legacy_tfs1_title(lang: Lang) -> &'static str {
    pick(lang, T_DLG_LEGACY_TFS1_TITLE)
}
#[must_use]
pub const fn dlg_legacy_tfs1_body(lang: Lang) -> &'static str {
    pick(lang, T_DLG_LEGACY_TFS1_BODY)
}
#[must_use]
pub const fn legacy_tfs1_declined_banner(lang: Lang) -> &'static str {
    pick(lang, T_LEGACY_TFS1_DECLINED)
}
#[must_use]
pub const fn worker_spawn_err_prog(lang: Lang) -> &'static str {
    pick(lang, T_WORKER_SPAWN_ERR_PROG)
}
#[must_use]
pub const fn worker_spawn_err(lang: Lang) -> &'static str {
    pick(lang, T_WORKER_SPAWN_ERR)
}
#[must_use]
pub const fn kdf_prog(lang: Lang) -> &'static str {
    pick(lang, T_KDF_PROG)
}
#[must_use]
pub const fn running_banner(mode: OperationMode, lang: Lang) -> &'static str {
    match mode {
        OperationMode::Encrypt => pick(lang, T_RUNNING_ENC),
        OperationMode::Decrypt => pick(lang, T_RUNNING_DEC),
    }
}
#[must_use]
pub const fn cancelling_banner(lang: Lang) -> &'static str {
    pick(lang, T_CANCELLING)
}
#[must_use]
pub const fn op_error_prog(lang: Lang) -> &'static str {
    pick(lang, T_OP_ERROR_PROG)
}
#[must_use]
pub const fn worker_no_res_prog(lang: Lang) -> &'static str {
    pick(lang, T_WORKER_NO_RES_PROG)
}
#[must_use]
pub const fn worker_no_res_banner(lang: Lang) -> &'static str {
    pick(lang, T_WORKER_NO_RES_BANNER)
}
#[must_use]
pub const fn clear_clip_busy_banner(lang: Lang) -> &'static str {
    pick(lang, T_CLEAR_CLIP_BUSY)
}
#[must_use]
pub const fn clear_done_banner(lang: Lang) -> &'static str {
    pick(lang, T_CLEAR_DONE)
}
#[must_use]
pub const fn close_comp_dialog_first(lang: Lang) -> &'static str {
    pick(lang, T_CLOSE_COMP_DIALOG_FIRST)
}
#[must_use]
pub const fn pick_src_for_ram(lang: Lang) -> &'static str {
    pick(lang, T_PICK_SRC_FOR_RAM)
}
#[must_use]
pub const fn src_not_found(lang: Lang) -> &'static str {
    pick(lang, T_SRC_NOT_FOUND)
}
#[must_use]
pub const fn enter_pw_for_viewer(lang: Lang) -> &'static str {
    pick(lang, T_ENTER_PW_FOR_VIEWER)
}
#[must_use]
pub const fn pw_truncated_banner(lang: Lang) -> &'static str {
    pick(lang, T_PW_TRUNCATED)
}
#[must_use]
pub const fn lock_session_prog(lang: Lang) -> &'static str {
    pick(lang, T_LOCK_SESSION_PROG)
}
#[must_use]
pub const fn lock_session_banner(lang: Lang) -> &'static str {
    pick(lang, T_LOCK_SESSION_BANNER)
}
#[must_use]
pub const fn idle_lock_banner(had_pw: bool, had_pq_or_clip: bool, lang: Lang) -> &'static str {
    match (had_pw, had_pq_or_clip) {
        (true, true) => pick(lang, T_IDLE_ALL),
        (true, false) => pick(lang, T_IDLE_PW),
        _ => pick(lang, T_IDLE_PQ),
    }
}

#[must_use]
pub fn progress_line(
    files_done: u64,
    files_total: u64,
    bytes_done: u64,
    bytes_total: u64,
    speed_bps: u64,
    current_suffix: &str,
    lang: Lang,
) -> String {
    let lbl = pick(
        lang,
        [
            "Files",
            "Файлов",
            "Dateien",
            "Fichiers",
            "Archivos",
            "Arquivos",
            "文件",
            "ファイル",
        ],
    );
    let bd = format_bytes(bytes_done, lang);
    let bt = format_bytes(bytes_total, lang);
    let sp = format_speed(speed_bps, lang);
    match lang {
        Lang::Fr => {
            format!("{lbl} : {files_done} / {files_total} • {bd} / {bt} • {sp}{current_suffix}")
        }
        Lang::ZhCn => {
            format!("{lbl}：{files_done} / {files_total} • {bd} / {bt} • {sp}{current_suffix}")
        }
        _ => format!("{lbl}: {files_done} / {files_total} • {bd} / {bt} • {sp}{current_suffix}"),
    }
}

#[must_use]
pub fn done_progress_line(
    files_processed: u64,
    total_bytes: u64,
    speed_bps: u64,
    lang: Lang,
) -> String {
    let sz = format_bytes(total_bytes, lang);
    let sp = format_speed(speed_bps, lang);
    match lang {
        Lang::En => {
            let unit = if files_processed == 1 {
                "file"
            } else {
                "files"
            };
            format!("Done: {files_processed} {unit} ({sz}) • {sp}")
        }
        Lang::Ru => format!("Готово: файлов — {files_processed} ({sz}) • {sp}"),
        Lang::De => {
            let unit = if files_processed == 1 {
                "Datei"
            } else {
                "Dateien"
            };
            format!("Fertig: {files_processed} {unit} ({sz}) • {sp}")
        }
        Lang::Fr => {
            let unit = if files_processed <= 1 {
                "fichier"
            } else {
                "fichiers"
            };
            format!("Terminé : {files_processed} {unit} ({sz}) • {sp}")
        }
        Lang::Es => {
            let unit = if files_processed == 1 {
                "archivo"
            } else {
                "archivos"
            };
            format!("Listo: {files_processed} {unit} ({sz}) • {sp}")
        }
        Lang::PtBr => {
            let unit = if files_processed == 1 {
                "arquivo"
            } else {
                "arquivos"
            };
            format!("Pronto: {files_processed} {unit} ({sz}) • {sp}")
        }
        Lang::ZhCn => format!("完成：{files_processed} 个文件（{sz}）• {sp}"),
        Lang::Ja => format!("完了：{files_processed} 件（{sz}）• {sp}"),
    }
}

#[must_use]
pub fn viewer_opened_banner(outer_name: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Secure Viewer opened: \"{outer_name}\" (0 bytes on disk)."),
        Lang::Ru => {
            format!("Окно безопасного просмотра открыто: «{outer_name}» (0 байт на диске).")
        }
        Lang::De => {
            format!("Sicherer Betrachter geöffnet: „{outer_name}“ (0 Bytes auf Datenträger).")
        }
        Lang::Fr => {
            format!("Visionneuse sécurisée ouverte : « {outer_name} » (0 octet sur disque).")
        }
        Lang::Es => format!("Visor seguro abierto: «{outer_name}» (0 bytes en disco)."),
        Lang::PtBr => format!("Visualizador seguro aberto: \"{outer_name}\" (0 bytes no disco)."),
        Lang::ZhCn => format!("已打开安全查看器：“{outer_name}”（磁盘写入 0 字节）。"),
        Lang::Ja => {
            format!("安全ビューアーを開きました：「{outer_name}」（ディスク書き込み 0 バイト）。")
        }
    }
}

#[must_use]
pub fn explorer_opened_banner(outer_name: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Secure RAM Explorer opened: \"{outer_name}\" (0 bytes on disk)."),
        Lang::Ru => format!("Защищённый проводник в RAM открыт: «{outer_name}» (0 байт на диске)."),
        Lang::De => format!("Sicherer RAM-Explorer geöffnet: „{outer_name}“ (0 Bytes auf Datenträger)."),
        Lang::Fr => format!("Explorateur sécurisé en RAM ouvert : « {outer_name} » (0 octet sur disque)."),
        Lang::Es => format!("Explorador seguro en RAM abierto: «{outer_name}» (0 bytes en disco)."),
        Lang::PtBr => format!("Explorador seguro na RAM aberto: \"{outer_name}\" (0 bytes no disco)."),
        Lang::ZhCn => format!("已打开安全内存资源管理器：“{outer_name}”（磁盘写入 0 字节）。"),
        Lang::Ja => format!("安全な RAM エクスプローラーを開きました：「{outer_name}」（ディスク書き込み 0 バイト）。"),
    }
}
