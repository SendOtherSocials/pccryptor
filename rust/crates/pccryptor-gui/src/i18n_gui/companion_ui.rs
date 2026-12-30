//! Compile-time Top-8 localization tables for the `SendOtherSocials` PC Companion window
//! (`BLK-15A`, `DEC-025`, `v2.3.0`).

use std::path::Path;

use pccryptor_core::{pick, ssd_wear_leveling_notice, Lang};

use super::L8;

const T_WDA_FAILED: L8 = [
    "Warning: Windows rejected WDA_EXCLUDEFROMCAPTURE — screen capture protection is inactive; password reveal is blocked.",
    "Внимание: Windows отклонила WDA_EXCLUDEFROMCAPTURE — защита от снимков экрана не активна, показ пароля заблокирован.",
    "Warnung: Windows lehnte WDA_EXCLUDEFROMCAPTURE ab — Aufnahmeschutz inaktiv, Passwortanzeige gesperrt.",
    "Attention : Windows a refusé WDA_EXCLUDEFROMCAPTURE — protection anti-capture inactive, affichage du mot de passe bloqué.",
    "Atención: Windows rechazó WDA_EXCLUDEFROMCAPTURE — protección anti-captura inactiva, visualización de contraseña bloqueada.",
    "Atenção: o Windows rejeitou WDA_EXCLUDEFROMCAPTURE — proteção contra captura inativa, exibição de senha bloqueada.",
    "警告：Windows 拒绝了 WDA_EXCLUDEFROMCAPTURE — 屏幕捕获保护未激活，已禁用密码明文显示。",
    "警告: Windows が WDA_EXCLUDEFROMCAPTURE を拒否しました — 画面キャプチャ保護が無効のためパスワード表示を制限しています。",
];

const T_INITIAL_STATUS: L8 = [
    "SendOtherSocials PC Companion: .ssbk keys stay strictly in protected RAM (0 plaintext key bytes on disk).",
    "ПК-компаньон SendOtherSocials: ключи .ssbk хранятся только в защищённой RAM (0 байт открытых ключей на диске).",
    "SendOtherSocials PC-Begleiter: .ssbk-Schlüssel bleiben nur im geschützten RAM (0 Klartext-Bytes auf Datenträger).",
    "Compagnon PC SendOtherSocials : les clés .ssbk restent en RAM protégée (0 octet en clair sur disque).",
    "Asistente PC SendOtherSocials: las claves .ssbk permanecen en RAM protegida (0 bytes en claro en disco).",
    "Parceiro PC SendOtherSocials: chaves .ssbk ficam apenas na RAM protegida (0 bytes em claro no disco).",
    "SendOtherSocials 电脑助手：.ssbk 密钥仅保存在受保护内存中（磁盘 0 字节明文密钥）。",
    "SendOtherSocials PC連携: .ssbk 鍵は保護 RAM 内のみに保持されます（ディスクへの平文鍵書き込み 0 バイト）。",
];

const T_ERR_CREATE_WINDOW: L8 = [
    "Failed to create the SendOtherSocials Companion window.",
    "Не удалось создать окно «Компаньон SOS».",
    "Fenster „SendOtherSocials-Begleiter“ konnte nicht erstellt werden.",
    "Impossible de créer la fenêtre Compagnon SendOtherSocials.",
    "No se pudo crear la ventana Asistente SendOtherSocials.",
    "Não foi possível criar a janela Parceiro SendOtherSocials.",
    "无法创建 SendOtherSocials 电脑助手窗口。",
    "SendOtherSocials PC連携ウィンドウを作成できませんでした。",
];

const T_REVEAL_BLOCKED_WDA: L8 = [
    "Password reveal is blocked: screen capture protection (WDA_EXCLUDEFROMCAPTURE) is inactive.",
    "Показ пароля заблокирован: защита от снимков экрана (WDA_EXCLUDEFROMCAPTURE) не активна.",
    "Passwortanzeige gesperrt: Aufnahmeschutz (WDA_EXCLUDEFROMCAPTURE) ist nicht aktiv.",
    "Affichage du mot de passe bloqué : protection anti-capture (WDA_EXCLUDEFROMCAPTURE) inactive.",
    "Visualización bloqueada: protección anti-captura (WDA_EXCLUDEFROMCAPTURE) inactiva.",
    "Exibição de senha bloqueada: proteção contra captura (WDA_EXCLUDEFROMCAPTURE) inativa.",
    "已禁止显示密码：屏幕捕获保护 (WDA_EXCLUDEFROMCAPTURE) 未激活。",
    "パスワード表示はブロックされています: 画面キャプチャ保護 (WDA_EXCLUDEFROMCAPTURE) が無効です。",
];

const T_PW_PLACEHOLDER: L8 = [
    "Password (.ssbk / .age / TFS1)",
    "Пароль (.ssbk / .age / TFS1)",
    "Passwort (.ssbk / .age / TFS1)",
    "Mot de passe (.ssbk / .age / TFS1)",
    "Contraseña (.ssbk / .age / TFS1)",
    "Senha (.ssbk / .age / TFS1)",
    "密码（.ssbk / .age / TFS1）",
    "パスワード (.ssbk / .age / TFS1)",
];

const T_PW_LABEL: L8 = [
    "Password (.ssbk / .age / TFS1):",
    "Пароль (.ssbk / .age / TFS1):",
    "Passwort (.ssbk / .age / TFS1):",
    "Mot de passe (.ssbk/.age/TFS1) :",
    "Contraseña (.ssbk/.age/TFS1):",
    "Senha (.ssbk / .age / TFS1):",
    "密码（.ssbk / .age / TFS1）：",
    "パスワード (.ssbk/.age/TFS1):",
];

const T_HEADER_TITLE: L8 = [
    "SendOtherSocials PC Companion (PQ .ssp / .age / TFS1)",
    "ПК-компаньон SendOtherSocials (PQ .ssp / .age / TFS1)",
    "SendOtherSocials PC-Begleiter (PQ .ssp / .age / TFS1)",
    "Compagnon PC SendOtherSocials (PQ .ssp / .age / TFS1)",
    "Asistente PC SendOtherSocials (PQ .ssp / .age / TFS1)",
    "Parceiro PC SendOtherSocials (PQ .ssp / .age / TFS1)",
    "SendOtherSocials 电脑助手 (PQ .ssp / .age / TFS1)",
    "SendOtherSocials PC連携 (PQ .ssp / .age / TFS1)",
];

const T_WDA_ACTIVE: L8 = [
    "WDA active",
    "WDA активна",
    "WDA aktiv",
    "WDA actif",
    "WDA activo",
    "WDA ativo",
    "WDA 已启用",
    "WDA 有効",
];
const T_WDA_OFF: L8 = [
    "WDA off",
    "WDA выкл",
    "WDA aus",
    "WDA inactif",
    "WDA inactivo",
    "WDA inativo",
    "WDA 未启用",
    "WDA 無効",
];

// Buttons
const T_BTN_GEN_PQA: L8 = [
    "New PQ-A",
    "Создать PQ-A",
    "Neu PQ-A",
    "Créer PQ-A",
    "Crear PQ-A",
    "Criar PQ-A",
    "生成 PQ-A",
    "PQ-A 作成",
];
const T_BTN_GEN_PQB: L8 = [
    "New PQ-B",
    "Создать PQ-B",
    "Neu PQ-B",
    "Créer PQ-B",
    "Crear PQ-B",
    "Criar PQ-B",
    "生成 PQ-B",
    "PQ-B 作成",
];
const T_BTN_IMPORT_SSBK: L8 = [
    "Open .ssbk...",
    "Открыть .ssbk...",
    "Öffnen .ssbk...",
    "Ouvrir .ssbk...",
    "Abrir .ssbk...",
    "Abrir .ssbk...",
    "打开 .ssbk...",
    ".ssbk を開く...",
];
const T_BTN_EXPORT_SSBK: L8 = [
    "Save .ssbk...",
    "Сохранить .ssbk...",
    "Speich. .ssbk...",
    "Enreg. .ssbk...",
    "Guardar .ssbk...",
    "Salvar .ssbk...",
    "保存 .ssbk...",
    ".ssbk を保存...",
];
const T_BTN_LOCK_VAULT: L8 = [
    "Clear keys",
    "Очистить ключи",
    "Schlüssel löschen",
    "Effacer clés",
    "Borrar claves",
    "Limpar chaves",
    "清除密钥",
    "鍵を消去",
];
const T_BTN_COPY_PUBKEY: L8 = [
    "Copy SOSPK1:",
    "Копир. SOSPK1:",
    "Kop. SOSPK1:",
    "Copier SOSPK1:",
    "Copiar SOSPK1:",
    "Copiar SOSPK1:",
    "复制 SOSPK1:",
    "SOSPK1: コピー",
];
const T_BTN_COPY_FP: L8 = [
    "Copy SOSFP1:",
    "Копир. SOSFP1:",
    "Kop. SOSFP1:",
    "Copier SOSFP1:",
    "Copiar SOSFP1:",
    "Copiar SOSFP1:",
    "复制 SOSFP1:",
    "SOSFP1: コピー",
];
const T_BTN_IMPORT_PEER: L8 = [
    "Peer .sspk...",
    "Контакт .sspk...",
    "Kontakt .sspk...",
    "Contact .sspk...",
    "Contacto .sspk...",
    "Contato .sspk...",
    "联系人 .sspk...",
    "相手 .sspk...",
];
const T_BTN_ENC_SSP: L8 = [
    "Encrypt .ssp",
    "Шифр. в .ssp",
    "Verschl. .ssp",
    "Chiffrer .ssp",
    "Cifrar .ssp",
    "Cifrar .ssp",
    "加密为 .ssp",
    ".ssp に暗号化",
];
const T_BTN_ENC_AGE: L8 = [
    "Encrypt .age",
    "Шифр. в .age",
    "Verschl. .age",
    "Chiffrer .age",
    "Cifrar .age",
    "Cifrar .age",
    "加密为 .age",
    ".age に暗号化",
];
const T_BTN_ENC_SOS_TFS1: L8 = [
    "Compat TFS1",
    "Совм. TFS1",
    "Kompat. TFS1",
    "Compat. TFS1",
    "Compat. TFS1",
    "Compat. TFS1",
    "兼容 TFS1",
    "互換 TFS1",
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
const T_BTN_CLOSE: L8 = [
    "Close",
    "Закрыть",
    "Schließen",
    "Fermer",
    "Cerrar",
    "Fechar",
    "关闭",
    "閉じる",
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

const T_SHRED_CHECKBOX_OFF: L8 = [
    "[ ] Delete original file after verification (shredder)",
    "[ ] Удалить исходный файл после проверки (шреддер)",
    "[ ] Originaldatei nach Prüfung löschen (Schredder)",
    "[ ] Supprimer l'original après vérification (broyeur)",
    "[ ] Eliminar original tras verificación (triturador)",
    "[ ] Excluir original após verificação (triturador)",
    "[ ] 验证后删除原文件（粉碎）",
    "[ ] 検証後に元ファイルを削除（シュレッダー）",
];
const T_SHRED_CHECKBOX_ON: L8 = [
    "[✓] Delete original file after verification (shredder)",
    "[✓] Удалить исходный файл после проверки (шреддер)",
    "[✓] Originaldatei nach Prüfung löschen (Schredder)",
    "[✓] Supprimer l'original après vérification (broyeur)",
    "[✓] Eliminar original tras verificación (triturador)",
    "[✓] Excluir original após verificação (triturador)",
    "[✓] 验证后删除原文件（粉碎）",
    "[✓] 検証後に元ファイルを削除（シュレッダー）",
];
const T_SHRED_TOGGLE_LABEL: L8 = [
    "Delete original file after crypto verification (shredder)",
    "Удалить исходный файл после криптопроверки (шреддер)",
    "Originaldatei nach Kryptoprüfung löschen (Schredder)",
    "Supprimer l'original après vérification crypto (broyeur)",
    "Eliminar archivo original tras verificación (triturador)",
    "Excluir arquivo original após verificação (triturador)",
    "加密验证后粉碎删除原文件",
    "暗号検証後に元ファイルを完全削除（シュレッダー）",
];

// Status messages
const T_KEYS_WIPED: L8 = [
    "PQ keys in RAM wiped (0 residue bytes).",
    "Ключи PQ в памяти очищены (0 байт остатка).",
    "PQ-Schlüssel im RAM gelöscht (0 Rest-Bytes).",
    "Clés PQ effacées en RAM (0 octet résiduel).",
    "Claves PQ borradas en RAM (0 bytes residuales).",
    "Chaves PQ apagadas na RAM (0 bytes residuais).",
    "内存中的 PQ 密钥已擦除（0 字节残留）。",
    "RAM 内の PQ 鍵を消去しました（残留 0 バイト）。",
];
const T_SHRED_ON_STATUS: L8 = [
    "Source file shredder ON (runs after .ssp / .age / TFS1 crypto verification & confirmation, bypassing Recycle Bin).",
    "Шреддер исходного файла ВКЛ (после криптопроверки .ssp / .age / TFS1 и подтверждения, мимо Корзины).",
    "Dateischredder EIN (nach .ssp/.age/TFS1-Prüfung und Bestätigung, ohne Papierkorb).",
    "Broyeur du fichier source ACTIVÉ (après vérification .ssp / .age / TFS1 et confirmation, sans Corbeille).",
    "Triturador de archivo original ACTIVADO (tras verificación .ssp / .age / TFS1 y confirmación, sin Papelera).",
    "Triturador de origem ATIVADO (após verificação .ssp / .age / TFS1 e confirmação, sem Lixeira).",
    "原文件粉碎已开启（在 .ssp / .age / TFS1 加密验证并确认后执行，不进回收站）。",
    "元ファイル完全削除 ON（.ssp / .age / TFS1 の暗号検証と確認後に実行、ごみ箱を経由しません）。",
];
const T_SHRED_OFF_STATUS: L8 = [
    "Source file shredder disabled (original file will be kept).",
    "Шреддер исходного файла отключён (исходник сохранится).",
    "Dateischredder deaktiviert (Originaldatei bleibt erhalten).",
    "Broyeur désactivé (le fichier source sera conservé).",
    "Triturador desactivado (el archivo original se conservará).",
    "Triturador desativado (o arquivo original será mantido).",
    "已关闭原文件粉碎（将保留原文件）。",
    "元ファイル完全削除は無効です（元ファイルは保持されます）。",
];
const T_CLEAR_CLIP_BUSY: L8 = [
    "Fields and PQ keys cleared, but the clipboard is busy — retry Clear (Ctrl+Shift+Delete) or wait for auto-clear.",
    "Поля и ключи PQ очищены, но буфер обмена занят другой программой — повторите «Очистить» (Ctrl+Shift+Delete) или дождитесь автоочистки.",
    "Felder und PQ-Schlüssel geleert, Zwischenablage jedoch belegt — „Leeren“ (Strg+Umschalt+Entf) wiederholen oder Auto-Löschung abwarten.",
    "Champs et clés PQ effacés, mais le presse-papiers est occupé — relancez « Effacer » (Ctrl+Maj+Suppr) ou attendez l'effacement auto.",
    "Campos y claves PQ borrados, pero el portapapeles está ocupado — repita «Limpiar» (Ctrl+Mayús+Supr) o espere el borrado automático.",
    "Campos e chaves PQ limpos, mas a área de transferência está ocupada — repita \"Limpar\" (Ctrl+Shift+Del) ou aguarde a limpeza automática.",
    "字段和 PQ 密钥已清空，但剪贴板正被其他程序占用 — 请重试“清除”(Ctrl+Shift+Delete) 或等待自动清除。",
    "入力欄と PQ 鍵を消去しましたが、クリップボードが使用中です。「クリア」(Ctrl+Shift+Delete) を再試行するか自動消去をお待ちください。",
];
const T_CLEAR_DONE: L8 = [
    "Done. Fields, PQ keys, and clipboard cleared.",
    "Готово. Поля, ключи PQ и буфер обмена очищены.",
    "Fertig. Felder, PQ-Schlüssel und Zwischenablage geleert.",
    "Terminé. Champs, clés PQ et presse-papiers effacés.",
    "Listo. Campos, claves PQ y portapapeles borrados.",
    "Pronto. Campos, chaves PQ e área de transferência limpos.",
    "已完成。字段、PQ 密钥和剪贴板均已清空。",
    "完了。入力欄、PQ 鍵、クリップボードを消去しました。",
];
const T_TITLE_OVERWRITE: L8 = [
    "Confirm overwrite",
    "Подтверждение перезаписи",
    "Überschreiben bestätigen",
    "Confirmer le remplacement",
    "Confirmar sobrescritura",
    "Confirmar sobrescrita",
    "确认覆盖",
    "上書きの確認",
];
const T_OVERWRITE_CANCELLED: L8 = [
    "Operation cancelled: overwriting the existing file was not confirmed.",
    "Операция отменена: перезапись существующего файла не подтверждена.",
    "Vorgang abgebrochen: Überschreiben der vorhandenen Datei nicht bestätigt.",
    "Opération annulée : le remplacement du fichier existant n'a pas été confirmé.",
    "Operación cancelada: no se confirmó la sobrescritura del archivo existente.",
    "Operação cancelada: sobrescrita do arquivo existente não confirmada.",
    "操作已取消：未确认覆盖现有文件。",
    "操作をキャンセルしました: 既存ファイルの上書きが確認されませんでした。",
];
const T_ERR_SPAWN_WORKER: L8 = [
    "Failed to spawn worker thread (OS resource limit).",
    "Не удалось создать рабочий поток (ограничение ресурсов ОС).",
    "Worker-Thread konnte nicht gestartet werden (OS-Ressourcenlimit).",
    "Impossible de créer le thread de travail (limite de ressources OS).",
    "No se pudo crear el hilo de trabajo (límite de recursos del SO).",
    "Falha ao criar thread de trabalho (limite de recursos do SO).",
    "无法创建工作线程（操作系统资源限制）。",
    "ワーカースレッドを作成できませんでした（OS リソース制限）。",
];
const T_CANCELLING: L8 = [
    "Cancelling operation... Temporary files will be removed; the original file is untouched.",
    "Отмена операции... Временные файлы будут удалены, исходник не затронут.",
    "Vorgang wird abgebrochen... Temporäre Dateien werden entfernt, Original bleibt unberührt.",
    "Annulation en cours... Les fichiers temporaires seront supprimés, l'original reste intact.",
    "Cancelando operación... Se eliminarán los temporales y el original permanecerá intacto.",
    "Cancelando operação... Arquivos temporários serão removidos; o original permanece intacto.",
    "正在取消操作... 临时文件将被删除，原文件不受影响。",
    "操作をキャンセルしています... 一時ファイルは削除され、元ファイルは変更されません。",
];
const T_SSBK_UNLOCKED_SHORT: L8 = [
    ".ssbk vault unlocked in RAM.",
    "Хранилище .ssbk разблокировано в RAM.",
    ".ssbk-Tresor im RAM entsperrt.",
    "Coffre .ssbk déverrouillé en RAM.",
    "Bóveda .ssbk desbloqueada en RAM.",
    "Cofre .ssbk desbloqueado na RAM.",
    "已在内存中解锁 .ssbk 密钥库。",
    ".ssbk キーストアを RAM 内に復号しました。",
];
const T_ERR_WORKER_EMPTY: L8 = [
    "Worker thread exited without a result.",
    "Рабочий поток завершился без результата.",
    "Worker-Thread ohne Ergebnis beendet.",
    "Le thread de travail s'est terminé sans résultat.",
    "El hilo de trabajo terminó sin resultado.",
    "A thread de trabalho encerrou sem resultado.",
    "工作线程结束但未返回结果。",
    "ワーカースレッドが結果なしで終了しました。",
];
const T_SESSION_LOCKED: L8 = [
    "Windows session locked: password, PQ keys, and clipboard wiped in RAM.",
    "Сеанс Windows заблокирован: пароль, ключи PQ и буфер обмена очищены в RAM.",
    "Windows-Sitzung gesperrt: Passwort, PQ-Schlüssel und Zwischenablage im RAM gelöscht.",
    "Session Windows verrouillée : mot de passe, clés PQ et presse-papiers effacés en RAM.",
    "Sesión de Windows bloqueada: contraseña, claves PQ y portapapeles borrados en RAM.",
    "Sessão do Windows bloqueada: senha, chaves PQ e área de transferência apagadas na RAM.",
    "Windows 会话已锁定：密码、PQ 密钥和剪贴板已在内存中擦除。",
    "Windows セッションがロックされました: パスワード、PQ 鍵、クリップボードを RAM から消去しました。",
];
const T_NEED_PW_IMPORT_SSBK: L8 = [
    "Enter the .ssbk backup password in the secure field before importing.",
    "Введите пароль от .ssbk в защищённое поле перед импортом.",
    "Geben Sie vor dem Import das .ssbk-Passwort in das geschützte Feld ein.",
    "Saisissez le mot de passe .ssbk dans le champ sécurisé avant d'importer.",
    "Introduzca la contraseña del .ssbk en el campo seguro antes de importar.",
    "Digite a senha do .ssbk no campo seguro antes de importar.",
    "导入前请在安全输入框中输入 .ssbk 密码。",
    "インポート前に安全な入力欄へ .ssbk のパスワードを入力してください。",
];
const T_PICK_OPEN_SSBK: L8 = [
    "Select encrypted .ssbk key backup",
    "Выберите зашифрованный бэкап ключей .ssbk",
    "Verschlüsseltes .ssbk-Schlüsselbackup wählen",
    "Sélectionner la sauvegarde chiffrée .ssbk",
    "Seleccionar copia cifrada de claves .ssbk",
    "Selecionar backup criptografado de chaves .ssbk",
    "选择加密的 .ssbk 密钥备份文件",
    "暗号化された .ssbk 鍵バックアップを選択",
];
const T_PW_CLEARED_DURING_PICK: L8 = [
    "Password was cleared while picking the file. Re-enter the password.",
    "Пароль был очищен во время выбора файла. Введите пароль повторно.",
    "Passwort wurde während der Dateiauswahl gelöscht. Bitte erneut eingeben.",
    "Le mot de passe a été effacé pendant la sélection du fichier. Veuillez le ressaisir.",
    "La contraseña se borró al elegir el archivo. Introdúzcala de nuevo.",
    "A senha foi limpa durante a seleção do arquivo. Digite novamente.",
    "选择文件期间密码已被清除，请重新输入密码。",
    "ファイル選択中にパスワードが消去されました。もう一度入力してください。",
];
const T_BUSY_UNLOCK_SSBK: L8 = [
    "Unlocking .ssbk vault in protected RAM...",
    "Идёт разблокировка хранилища .ssbk в защищённой RAM...",
    ".ssbk-Tresor wird im geschützten RAM entsperrt...",
    "Déverrouillage du coffre .ssbk en RAM protégée...",
    "Desbloqueando bóveda .ssbk en RAM protegida...",
    "Desbloqueando cofre .ssbk na RAM protegida...",
    "正在受保护内存中解锁 .ssbk 密钥库...",
    "保護 RAM 内で .ssbk キーストアを復号中...",
];
const T_NEED_PW_EXPORT_SSBK: L8 = [
    "Enter a password to protect the exported .ssbk backup.",
    "Введите пароль для защиты экспортируемого файла .ssbk.",
    "Geben Sie ein Passwort zum Schutz der exportierten .ssbk-Datei ein.",
    "Saisissez un mot de passe pour protéger le fichier .ssbk exporté.",
    "Introduzca una contraseña para proteger el archivo .ssbk exportado.",
    "Digite uma senha para proteger o arquivo .ssbk exportado.",
    "请输入用于保护导出的 .ssbk 备份文件的密码。",
    "エクスポートする .ssbk ファイルを保護するパスワードを入力してください。",
];
const T_PICK_SAVE_SSBK: L8 = [
    "Save encrypted .ssbk backup",
    "Сохранить зашифрованный бэкап .ssbk",
    "Verschlüsseltes .ssbk-Backup speichern",
    "Enregistrer la sauvegarde chiffrée .ssbk",
    "Guardar copia cifrada .ssbk",
    "Salvar backup criptografado .ssbk",
    "保存加密的 .ssbk 备份",
    "暗号化 .ssbk バックアップを保存",
];
const T_PW_CLEARED_DURING_CONFIRM: L8 = [
    "Password was cleared during confirmation. Re-enter the password.",
    "Пароль был очищен во время подтверждения. Введите пароль повторно.",
    "Passwort wurde während der Bestätigung gelöscht. Bitte erneut eingeben.",
    "Le mot de passe a été effacé pendant la confirmation. Veuillez le ressaisir.",
    "La contraseña se borró durante la confirmación. Introdúzcala de nuevo.",
    "A senha foi limpa durante a confirmação. Digite novamente.",
    "确认期间密码已被清除，请重新输入密码。",
    "確認中にパスワードが消去されました。もう一度入力してください。",
];
const T_BUSY_EXPORT_SSBK: L8 = [
    "Exporting encrypted .ssbk backup...",
    "Экспорт зашифрованного бэкапа .ssbk...",
    "Verschlüsseltes .ssbk-Backup wird exportiert...",
    "Exportation de la sauvegarde chiffrée .ssbk...",
    "Exportando copia cifrada .ssbk...",
    "Exportando backup criptografado .ssbk...",
    "正在导出加密的 .ssbk 备份...",
    "暗号化 .ssbk バックアップをエクスポート中...",
];
const T_COPIED_PROTECTED: L8 = [
    "Copied to protected clipboard (no Windows history or cloud sync; auto-clears in 30 s).",
    "Скопировано в защищённый буфер обмена (без истории и облака Windows; автоочистка через 30 с).",
    "In geschützte Zwischenablage kopiert (kein Windows-Verlauf/Cloud; Auto-Löschung in 30 s).",
    "Copié dans le presse-papiers protégé (sans historique ni cloud Windows ; effacement auto dans 30 s).",
    "Copiado al portapapeles protegido (sin historial ni nube de Windows; borrado automático en 30 s).",
    "Copiado para a área de transferência protegida (sem histórico ou nuvem; limpeza automática em 30 s).",
    "已复制到受保护剪贴板（不记录历史或云同步；30 秒后自动清除）。",
    "保護クリップボードにコピーしました（履歴・クラウド同期なし、30秒後に自動消去）。",
];
const T_PICK_OPEN_PEER: L8 = [
    "Select peer public key (.sspk / .txt)",
    "Выберите открытый ключ контакта (.sspk / .txt)",
    "Öffentlichen Kontaktschlüssel wählen (.sspk / .txt)",
    "Sélectionner la clé publique du contact (.sspk / .txt)",
    "Seleccionar clave pública del contacto (.sspk / .txt)",
    "Selecionar chave pública do contato (.sspk / .txt)",
    "选择联系人公钥文件 (.sspk / .txt)",
    "連絡先の公開鍵を選択 (.sspk / .txt)",
];
const T_PICK_SAVE_SSP: L8 = [
    "Save post-quantum .ssp file",
    "Сохранить постквантовый файл .ssp",
    "Post-Quanten-Datei .ssp speichern",
    "Enregistrer le fichier post-quantique .ssp",
    "Guardar archivo poscuántico .ssp",
    "Salvar arquivo pós-quântico .ssp",
    "保存后量子加密文件 .ssp",
    "耐量子暗号 .ssp ファイルを保存",
];
const T_TITLE_CONFIRM_SHRED: L8 = [
    "Confirm original file deletion",
    "Подтверждение удаления исходного файла",
    "Löschen der Originaldatei bestätigen",
    "Confirmer la suppression de l'original",
    "Confirmar eliminación del archivo original",
    "Confirmar exclusão do arquivo original",
    "确认删除原文件",
    "元ファイル削除の確認",
];
const T_SSP_SHRED_CLAUSE: L8 = [
    "atomic sync_all and full on-disk AEAD (AES-256-GCM) verification",
    "атомарного sync_all и полной проверки AEAD (AES-256-GCM) на диске",
    "atomarem sync_all und vollständiger AEAD-Prüfung (AES-256-GCM) auf dem Datenträger",
    "sync_all atomique et vérification AEAD (AES-256-GCM) complète sur disque",
    "sync_all atómico y verificación AEAD (AES-256-GCM) completa en disco",
    "sync_all atômico e verificação AEAD (AES-256-GCM) completa em disco",
    "原子 sync_all 落盘与完整的磁盘 AEAD (AES-256-GCM) 校验",
    "アトミック sync_all とディスク上の完全な AEAD (AES-256-GCM) 検証",
];
const T_SSP_CANCELLED_SHRED: L8 = [
    ".ssp encryption cancelled: original file deletion was not confirmed.",
    "Шифрование .ssp отменено: удаление исходника не подтверждено.",
    ".ssp-Verschlüsselung abgebrochen: Löschen der Originaldatei nicht bestätigt.",
    "Chiffrement .ssp annulé : la suppression de l'original n'a pas été confirmée.",
    "Cifrado .ssp cancelado: no se confirmó la eliminación del original.",
    "Criptografia .ssp cancelada: exclusão do original não confirmada.",
    "已取消 .ssp 加密：未确认删除原文件。",
    ".ssp 暗号化をキャンセルしました: 元ファイル削除が確認されませんでした。",
];
const T_BUSY_ENC_SSP: L8 = [
    "Encrypting to post-quantum .ssp...",
    "Идёт шифрование в постквантовый .ssp...",
    "Verschlüsselung in Post-Quanten-.ssp läuft...",
    "Chiffrement post-quantique .ssp en cours...",
    "Cifrando a formato poscuántico .ssp...",
    "Criptografando para .ssp pós-quântico...",
    "正在加密为后量子 .ssp...",
    "耐量子 .ssp に暗号化中...",
];
const T_NEED_PW_AGE: L8 = [
    "Enter a password to encrypt the file into standard .age format.",
    "Введите пароль для шифрования файла в стандартный формат .age.",
    "Geben Sie ein Passwort zum Verschlüsseln im Standardformat .age ein.",
    "Saisissez un mot de passe pour chiffrer au format standard .age.",
    "Introduzca una contraseña para cifrar el archivo en formato estándar .age.",
    "Digite uma senha para criptografar no formato padrão .age.",
    "请输入用于将文件加密为标准 .age 格式的密码。",
    "標準 .age 形式で暗号化するためのパスワードを入力してください。",
];
const T_PICK_SAVE_AGE: L8 = [
    "Save encrypted .age file",
    "Сохранить зашифрованный файл .age",
    "Verschlüsselte .age-Datei speichern",
    "Enregistrer le fichier chiffré .age",
    "Guardar archivo cifrado .age",
    "Salvar arquivo criptografado .age",
    "保存加密的 .age 文件",
    "暗号化 .age ファイルを保存",
];
const T_AGE_SHRED_CLAUSE: L8 = [
    "atomic sync_all and full on-disk header HMAC + ChaCha20-Poly1305 STREAM verification",
    "атомарного sync_all и полной проверки HMAC заголовка и ChaCha20-Poly1305 STREAM на диске",
    "atomarem sync_all und vollständiger Header-HMAC- und ChaCha20-Poly1305-STREAM-Prüfung auf dem Datenträger",
    "sync_all atomique et vérification complète du HMAC d'en-tête et ChaCha20-Poly1305 STREAM sur disque",
    "sync_all atómico y verificación completa de HMAC de cabecera y ChaCha20-Poly1305 STREAM en disco",
    "sync_all atômico e verificação completa de HMAC do cabeçalho e ChaCha20-Poly1305 STREAM em disco",
    "原子 sync_all 落盘与完整的磁盘头 HMAC 及 ChaCha20-Poly1305 STREAM 校验",
    "アトミック sync_all とディスク上のヘッダー HMAC + ChaCha20-Poly1305 STREAM 完全検証",
];
const T_AGE_CANCELLED_SHRED: L8 = [
    ".age encryption cancelled: original file deletion was not confirmed.",
    "Шифрование .age отменено: удаление исходника не подтверждено.",
    ".age-Verschlüsselung abgebrochen: Löschen der Originaldatei nicht bestätigt.",
    "Chiffrement .age annulé : la suppression de l'original n'a pas été confirmée.",
    "Cifrado .age cancelado: no se confirmó la eliminación del original.",
    "Criptografia .age cancelada: exclusão do original não confirmada.",
    "已取消 .age 加密：未确认删除原文件。",
    ".age 暗号化をキャンセルしました: 元ファイル削除が確認されませんでした。",
];
const T_BUSY_ENC_AGE: L8 = [
    "Encrypting to age-encryption.org/v1...",
    "Идёт шифрование в age-encryption.org/v1...",
    "Verschlüsselung in age-encryption.org/v1 läuft...",
    "Chiffrement vers age-encryption.org/v1 en cours...",
    "Cifrando a age-encryption.org/v1...",
    "Criptografando para age-encryption.org/v1...",
    "正在加密为 age-encryption.org/v1...",
    "age-encryption.org/v1 に暗号化中...",
];
const T_NEED_PW_SOS_TFS1: L8 = [
    "Enter a password to encrypt into SendOtherSocials TFS1.",
    "Введите пароль для шифрования в SendOtherSocials TFS1.",
    "Geben Sie ein Passwort zum Verschlüsseln in SendOtherSocials TFS1 ein.",
    "Saisissez un mot de passe pour chiffrer en SendOtherSocials TFS1.",
    "Introduzca una contraseña para cifrar en SendOtherSocials TFS1.",
    "Digite uma senha para criptografar em SendOtherSocials TFS1.",
    "请输入用于加密为 SendOtherSocials TFS1 的密码。",
    "SendOtherSocials TFS1 で暗号化するパスワードを入力してください。",
];
const T_PICK_SAVE_SOS_TFS1: L8 = [
    "Save compatible SendOtherSocials TFS1 (.zip)",
    "Сохранить совместимый SendOtherSocials TFS1 (.zip)",
    "Kompatible SendOtherSocials-TFS1-Datei (.zip) speichern",
    "Enregistrer SendOtherSocials TFS1 compatible (.zip)",
    "Guardar SendOtherSocials TFS1 compatible (.zip)",
    "Salvar SendOtherSocials TFS1 compatível (.zip)",
    "保存兼容的 SendOtherSocials TFS1 (.zip)",
    "互換 SendOtherSocials TFS1 (.zip) を保存",
];
const T_SOS_TFS1_SHRED_CLAUSE: L8 = [
    "on-disk verification of the SendOtherSocials TFS1 header, salt, exact size, and ciphertext SHA-256",
    "проверки заголовка, соли, точного размера и SHA-256 шифротекста контейнера SendOtherSocials TFS1 на диске",
    "Prüfung von Header, Salt, exakter Größe und Chiffretext-SHA-256 des SendOtherSocials-TFS1-Containers auf dem Datenträger",
    "vérification sur disque de l'en-tête, du sel, de la taille exacte et du SHA-256 du chiffré SendOtherSocials TFS1",
    "verificación en disco de cabecera, sal, tamaño exacto y SHA-256 del texto cifrado SendOtherSocials TFS1",
    "verificação em disco do cabeçalho, salt, tamanho exato e SHA-256 do texto cifrado SendOtherSocials TFS1",
    "磁盘上对 SendOtherSocials TFS1 文件头、盐值、精确大小和密文 SHA-256 的校验",
    "ディスク上の SendOtherSocials TFS1 ヘッダー・ソルト・正確なサイズ・暗号文 SHA-256 の検証",
];
const T_SOS_TFS1_NO_MAC_PROMPT: L8 = [
    "SendOtherSocials TFS1 has NO cryptographic MAC tag.\nUse it only for compatibility with older SendOtherSocials versions.\n\nContinue encrypting into legacy TFS1?",
    "Формат SendOtherSocials TFS1 НЕ имеет криптографического MAC-тега.\nИспользуйте его только для совместимости со старыми версиями SendOtherSocials.\n\nПродолжить шифрование в устаревший TFS1?",
    "SendOtherSocials TFS1 besitzt KEIN kryptografisches MAC-Tag.\nVerwenden Sie dieses Format nur für Kompatibilität mit älteren SendOtherSocials-Versionen.\n\nVerschlüsselung im veralteten TFS1 fortsetzen?",
    "SendOtherSocials TFS1 ne possède AUCUN tag MAC cryptographique.\nUtilisez-le uniquement pour la compatibilité avec d'anciennes versions de SendOtherSocials.\n\nPoursuivre le chiffrement en TFS1 hérité ?",
    "SendOtherSocials TFS1 NO tiene etiqueta MAC criptográfica.\nÚselo solo por compatibilidad con versiones antiguas de SendOtherSocials.\n\n¿Continuar cifrando en TFS1 heredado?",
    "SendOtherSocials TFS1 NÃO possui tag MAC criptográfica.\nUse apenas para compatibilidade com versões antigas do SendOtherSocials.\n\nContinuar criptografando em TFS1 legado?",
    "SendOtherSocials TFS1 不包含加密 MAC 认证标签。\n仅在需要兼容旧版 SendOtherSocials 时使用。\n\n是否继续加密为旧版 TFS1？",
    "SendOtherSocials TFS1 には暗号学的 MAC タグがありません。\n旧バージョンの SendOtherSocials との互換性維持のみに使用してください。\n\n旧形式 TFS1 での暗号化を続行しますか？",
];
const T_TITLE_TFS1_SHRED: L8 = [
    "Confirm TFS1 (no MAC) and original file deletion",
    "Подтверждение TFS1 (без MAC) и удаления исходника",
    "TFS1 (ohne MAC) und Löschen des Originals bestätigen",
    "Confirmer TFS1 (sans MAC) et suppression de l'original",
    "Confirmar TFS1 (sin MAC) y eliminación del original",
    "Confirmar TFS1 (sem MAC) e exclusão do original",
    "确认 TFS1（无 MAC）并删除原文件",
    "TFS1（MAC なし）および元ファイル削除の確認",
];
const T_TITLE_TFS1_COMPAT: L8 = [
    "Compatibility warning (no MAC)",
    "Предупреждение совместимости (без MAC)",
    "Kompatibilitätswarnung (ohne MAC)",
    "Avertissement de compatibilité (sans MAC)",
    "Advertencia de compatibilidad (sin MAC)",
    "Aviso de compatibilidade (sem MAC)",
    "兼容性警告（无 MAC）",
    "互換性の警告（MAC なし）",
];
const T_SOS_TFS1_CANCELLED: L8 = [
    "SendOtherSocials TFS1 encryption cancelled.",
    "Шифрование в SendOtherSocials TFS1 отменено.",
    "Verschlüsselung in SendOtherSocials TFS1 abgebrochen.",
    "Chiffrement en SendOtherSocials TFS1 annulé.",
    "Cifrado en SendOtherSocials TFS1 cancelado.",
    "Criptografia em SendOtherSocials TFS1 cancelada.",
    "已取消 SendOtherSocials TFS1 加密。",
    "SendOtherSocials TFS1 暗号化をキャンセルしました。",
];
const T_BUSY_ENC_SOS_TFS1: L8 = [
    "Encrypting to compatible SendOtherSocials TFS1...",
    "Идёт шифрование в совместимый SendOtherSocials TFS1...",
    "Verschlüsselung in kompatibles SendOtherSocials TFS1 läuft...",
    "Chiffrement en SendOtherSocials TFS1 compatible...",
    "Cifrando a SendOtherSocials TFS1 compatible...",
    "Criptografando para SendOtherSocials TFS1 compatível...",
    "正在加密为兼容的 SendOtherSocials TFS1...",
    "互換 SendOtherSocials TFS1 に暗号化中...",
];
const T_PICK_FILE_ENCRYPT: L8 = [
    "Select file to encrypt",
    "Выберите файл для шифрования",
    "Zu verschlüsselnde Datei wählen",
    "Sélectionner un fichier à chiffrer",
    "Seleccionar archivo para cifrar",
    "Selecionar arquivo para criptografar",
    "选择要加密的文件",
    "暗号化するファイルを選択",
];
const T_PW_TRUNCATED: L8 = [
    "Warning: pasted password exceeded the 4096-byte maximum and was truncated.",
    "Внимание: вставленный пароль превышает максимальный размер 4096 байт и был обрезан.",
    "Warnung: Das eingefügte Passwort überschritt 4096 Bytes und wurde gekürzt.",
    "Attention : le mot de passe collé dépassait 4096 octets et a été tronqué.",
    "Atención: la contraseña pegada superó el máximo de 4096 bytes y fue truncada.",
    "Atenção: a senha colada excedeu o máximo de 4096 bytes e foi truncada.",
    "警告：粘贴的密码超过 4096 字节上限，已被截断。",
    "警告: 貼り付けたパスワードが上限 4096 バイトを超えたため切り詰められました。",
];
const T_VAULT_LOCKED_PILL: L8 = [
    "No keys loaded",
    "Ключи не загружены",
    "Keine Schlüssel",
    "Aucune clé",
    "Sin claves",
    "Sem chaves",
    "未加载密钥",
    "鍵未読込",
];
const T_VAULT_LOCKED_DESC: L8 = [
    "PQ key vault (.ssbk): LOCKED.\nCreate a new PQ-A/PQ-B key or open an existing .ssbk backup from SendOtherSocials.",
    "Хранилище ключей PQ (.ssbk): НЕ РАЗБЛОКИРОВАНО.\nСоздайте новый ключ PQ-A/PQ-B или откройте существующий бэкап .ssbk из SendOtherSocials.",
    "PQ-Schlüsseltresor (.ssbk): GESPERRT.\nErstellen Sie einen neuen PQ-A/PQ-B-Schlüssel oder öffnen Sie ein bestehendes .ssbk-Backup aus SendOtherSocials.",
    "Coffre de clés PQ (.ssbk) : VERROUILLÉ.\nCréez une clé PQ-A/PQ-B ou ouvrez une sauvegarde .ssbk existante de SendOtherSocials.",
    "Bóveda de claves PQ (.ssbk): BLOQUEADA.\nCree una nueva clave PQ-A/PQ-B o abra una copia .ssbk existente de SendOtherSocials.",
    "Cofre de chaves PQ (.ssbk): BLOQUEADO.\nCrie uma nova chave PQ-A/PQ-B ou abra um backup .ssbk existente do SendOtherSocials.",
    "PQ 密钥库 (.ssbk)：未解锁。\n请创建新的 PQ-A/PQ-B 密钥，或打开 SendOtherSocials 的现有 .ssbk 备份。",
    "PQ キーストア (.ssbk): 未復号。\n新しい PQ-A/PQ-B 鍵を作成するか、SendOtherSocials の既存 .ssbk バックアップを開いてください。",
];
const T_CLIP_AUTO_CLEARED: L8 = [
    "Protected clipboard was automatically cleared after timeout.",
    "Защищённый буфер обмена автоматически очищен по таймеру.",
    "Geschützte Zwischenablage automatisch nach Zeitablauf geleert.",
    "Presse-papiers protégé effacé automatiquement après expiration.",
    "Portapapeles protegido borrado automáticamente al vencer el temporizador.",
    "Área de transferência protegida limpa automaticamente após o tempo limite.",
    "受保护剪贴板已按计时器自动清除。",
    "保護クリップボードをタイムアウトにより自動消去しました。",
];
const T_CLIP_OVERWRITTEN: L8 = [
    "Clipboard timer expired (already overwritten by another application).",
    "Таймер буфера истёк (буфер уже был перезаписан другой программой).",
    "Zwischenablage-Timer abgelaufen (bereits durch anderes Programm überschrieben).",
    "Minuteur du presse-papiers expiré (déjà remplacé par une autre application).",
    "Temporizador del portapapeles vencido (ya fue sobrescrito por otra aplicación).",
    "Tempo da área de transferência expirou (já sobrescrita por outro aplicativo).",
    "剪贴板计时器已到期（内容已被其他程序覆盖）。",
    "クリップボードタイマー満了（既に別アプリによって上書きされています）。",
];
const T_CLIP_RETRY_BUSY: L8 = [
    "Clipboard is busy — auto-clear will retry on the next tick.",
    "Буфер обмена занят — повторная автоочистка при следующем тике.",
    "Zwischenablage belegt — Auto-Löschung wird beim nächsten Takt wiederholt.",
    "Presse-papiers occupé — nouvelle tentative d'effacement auto au prochain cycle.",
    "Portapapeles ocupado — se reintentará el borrado automático en el siguiente ciclo.",
    "Área de transferência ocupada — nova tentativa de limpeza automática no próximo ciclo.",
    "剪贴板正忙 — 将在下次计时重新尝试自动清除。",
    "クリップボードが使用中です — 次のタイミングで自動消去を再試行します。",
];
const T_IDLE_LOCKED: L8 = [
    "Idle auto-lock (5 min): password, PQ keys, and clipboard wiped in RAM.",
    "Автоблокировка по простою (5 мин): пароль, ключи PQ и буфер обмена очищены в RAM.",
    "Inaktivitäts-Sperre (5 Min.): Passwort, PQ-Schlüssel und Zwischenablage im RAM gelöscht.",
    "Verrouillage auto d'inactivité (5 min) : mot de passe, clés PQ et presse-papiers effacés en RAM.",
    "Bloqueo automático por inactividad (5 min): contraseña, claves PQ y portapapeles borrados en RAM.",
    "Bloqueio automático por inatividade (5 min): senha, chaves PQ e área de transferência apagadas na RAM.",
    "空闲自动锁定（5 分钟）：密码、PQ 密钥和剪贴板已在内存中擦除。",
    "アイドル自動ロック（5分）: パスワード、PQ 鍵、クリップボードを RAM から消去しました。",
];

#[must_use]
pub const fn wda_failed_status(lang: Lang) -> &'static str {
    pick(lang, T_WDA_FAILED)
}
#[must_use]
pub const fn initial_status(lang: Lang) -> &'static str {
    pick(lang, T_INITIAL_STATUS)
}
#[must_use]
pub const fn err_create_window(lang: Lang) -> &'static str {
    pick(lang, T_ERR_CREATE_WINDOW)
}
#[must_use]
pub const fn reveal_blocked_wda(lang: Lang) -> &'static str {
    pick(lang, T_REVEAL_BLOCKED_WDA)
}
#[must_use]
pub const fn pw_placeholder(lang: Lang) -> &'static str {
    pick(lang, T_PW_PLACEHOLDER)
}
#[must_use]
pub const fn pw_label(lang: Lang) -> &'static str {
    pick(lang, T_PW_LABEL)
}
#[must_use]
pub const fn header_title(lang: Lang) -> &'static str {
    pick(lang, T_HEADER_TITLE)
}
#[must_use]
pub const fn wda_badge(active: bool, lang: Lang) -> &'static str {
    if active {
        pick(lang, T_WDA_ACTIVE)
    } else {
        pick(lang, T_WDA_OFF)
    }
}
#[must_use]
pub const fn btn_gen_pqa(lang: Lang) -> &'static str {
    pick(lang, T_BTN_GEN_PQA)
}
#[must_use]
pub const fn btn_gen_pqb(lang: Lang) -> &'static str {
    pick(lang, T_BTN_GEN_PQB)
}
#[must_use]
pub const fn btn_import_ssbk(lang: Lang) -> &'static str {
    pick(lang, T_BTN_IMPORT_SSBK)
}
#[must_use]
pub const fn btn_export_ssbk(lang: Lang) -> &'static str {
    pick(lang, T_BTN_EXPORT_SSBK)
}
#[must_use]
pub const fn btn_lock_vault(lang: Lang) -> &'static str {
    pick(lang, T_BTN_LOCK_VAULT)
}
#[must_use]
pub const fn btn_copy_pubkey(lang: Lang) -> &'static str {
    pick(lang, T_BTN_COPY_PUBKEY)
}
#[must_use]
pub const fn btn_copy_fp(lang: Lang) -> &'static str {
    pick(lang, T_BTN_COPY_FP)
}
#[must_use]
pub const fn btn_import_peer(lang: Lang) -> &'static str {
    pick(lang, T_BTN_IMPORT_PEER)
}
#[must_use]
pub const fn btn_enc_ssp(lang: Lang) -> &'static str {
    pick(lang, T_BTN_ENC_SSP)
}
#[must_use]
pub const fn btn_enc_age(lang: Lang) -> &'static str {
    pick(lang, T_BTN_ENC_AGE)
}
#[must_use]
pub const fn btn_enc_sos_tfs1(lang: Lang) -> &'static str {
    pick(lang, T_BTN_ENC_SOS_TFS1)
}
#[must_use]
pub const fn btn_clear(lang: Lang) -> &'static str {
    pick(lang, T_BTN_CLEAR)
}
#[must_use]
pub const fn btn_close(lang: Lang) -> &'static str {
    pick(lang, T_BTN_CLOSE)
}
#[must_use]
pub const fn btn_cancel(lang: Lang) -> &'static str {
    pick(lang, T_BTN_CANCEL)
}
#[must_use]
pub const fn shred_checkbox_caption(checked: bool, lang: Lang) -> &'static str {
    if checked {
        pick(lang, T_SHRED_CHECKBOX_ON)
    } else {
        pick(lang, T_SHRED_CHECKBOX_OFF)
    }
}
#[must_use]
pub const fn shred_toggle_label(lang: Lang) -> &'static str {
    pick(lang, T_SHRED_TOGGLE_LABEL)
}
#[must_use]
pub const fn keys_wiped(lang: Lang) -> &'static str {
    pick(lang, T_KEYS_WIPED)
}
#[must_use]
pub const fn shred_toggle_status(enabled: bool, lang: Lang) -> &'static str {
    if enabled {
        pick(lang, T_SHRED_ON_STATUS)
    } else {
        pick(lang, T_SHRED_OFF_STATUS)
    }
}
#[must_use]
pub const fn clear_clip_busy(lang: Lang) -> &'static str {
    pick(lang, T_CLEAR_CLIP_BUSY)
}
#[must_use]
pub const fn clear_done(lang: Lang) -> &'static str {
    pick(lang, T_CLEAR_DONE)
}
#[must_use]
pub const fn title_overwrite(lang: Lang) -> &'static str {
    pick(lang, T_TITLE_OVERWRITE)
}
#[must_use]
pub const fn overwrite_cancelled(lang: Lang) -> &'static str {
    pick(lang, T_OVERWRITE_CANCELLED)
}
#[must_use]
pub const fn err_spawn_worker(lang: Lang) -> &'static str {
    pick(lang, T_ERR_SPAWN_WORKER)
}
#[must_use]
pub const fn cancelling_status(lang: Lang) -> &'static str {
    pick(lang, T_CANCELLING)
}
#[must_use]
pub const fn ssbk_unlocked_short(lang: Lang) -> &'static str {
    pick(lang, T_SSBK_UNLOCKED_SHORT)
}
#[must_use]
pub const fn err_worker_empty(lang: Lang) -> &'static str {
    pick(lang, T_ERR_WORKER_EMPTY)
}
#[must_use]
pub const fn session_locked(lang: Lang) -> &'static str {
    pick(lang, T_SESSION_LOCKED)
}
#[must_use]
pub const fn need_pw_import_ssbk(lang: Lang) -> &'static str {
    pick(lang, T_NEED_PW_IMPORT_SSBK)
}
#[must_use]
pub const fn pick_open_ssbk(lang: Lang) -> &'static str {
    pick(lang, T_PICK_OPEN_SSBK)
}
#[must_use]
pub const fn pw_cleared_during_pick(lang: Lang) -> &'static str {
    pick(lang, T_PW_CLEARED_DURING_PICK)
}
#[must_use]
pub const fn busy_unlock_ssbk(lang: Lang) -> &'static str {
    pick(lang, T_BUSY_UNLOCK_SSBK)
}
#[must_use]
pub const fn need_pw_export_ssbk(lang: Lang) -> &'static str {
    pick(lang, T_NEED_PW_EXPORT_SSBK)
}
#[must_use]
pub const fn pick_save_ssbk(lang: Lang) -> &'static str {
    pick(lang, T_PICK_SAVE_SSBK)
}
#[must_use]
pub const fn pw_cleared_during_confirm(lang: Lang) -> &'static str {
    pick(lang, T_PW_CLEARED_DURING_CONFIRM)
}
#[must_use]
pub const fn busy_export_ssbk(lang: Lang) -> &'static str {
    pick(lang, T_BUSY_EXPORT_SSBK)
}
#[must_use]
pub const fn copied_protected(lang: Lang) -> &'static str {
    pick(lang, T_COPIED_PROTECTED)
}
#[must_use]
pub const fn pick_open_peer(lang: Lang) -> &'static str {
    pick(lang, T_PICK_OPEN_PEER)
}
#[must_use]
pub const fn pick_save_ssp(lang: Lang) -> &'static str {
    pick(lang, T_PICK_SAVE_SSP)
}
#[must_use]
pub const fn title_confirm_shred(lang: Lang) -> &'static str {
    pick(lang, T_TITLE_CONFIRM_SHRED)
}
#[must_use]
pub const fn ssp_shred_clause(lang: Lang) -> &'static str {
    pick(lang, T_SSP_SHRED_CLAUSE)
}
#[must_use]
pub const fn ssp_cancelled_shred(lang: Lang) -> &'static str {
    pick(lang, T_SSP_CANCELLED_SHRED)
}
#[must_use]
pub const fn busy_enc_ssp(lang: Lang) -> &'static str {
    pick(lang, T_BUSY_ENC_SSP)
}
#[must_use]
pub const fn need_pw_age(lang: Lang) -> &'static str {
    pick(lang, T_NEED_PW_AGE)
}
#[must_use]
pub const fn pick_save_age(lang: Lang) -> &'static str {
    pick(lang, T_PICK_SAVE_AGE)
}
#[must_use]
pub const fn age_shred_clause(lang: Lang) -> &'static str {
    pick(lang, T_AGE_SHRED_CLAUSE)
}
#[must_use]
pub const fn age_cancelled_shred(lang: Lang) -> &'static str {
    pick(lang, T_AGE_CANCELLED_SHRED)
}
#[must_use]
pub const fn busy_enc_age(lang: Lang) -> &'static str {
    pick(lang, T_BUSY_ENC_AGE)
}
#[must_use]
pub const fn need_pw_sos_tfs1(lang: Lang) -> &'static str {
    pick(lang, T_NEED_PW_SOS_TFS1)
}
#[must_use]
pub const fn pick_save_sos_tfs1(lang: Lang) -> &'static str {
    pick(lang, T_PICK_SAVE_SOS_TFS1)
}
#[must_use]
pub const fn sos_tfs1_shred_clause(lang: Lang) -> &'static str {
    pick(lang, T_SOS_TFS1_SHRED_CLAUSE)
}
#[must_use]
pub const fn sos_tfs1_no_mac_prompt(lang: Lang) -> &'static str {
    pick(lang, T_SOS_TFS1_NO_MAC_PROMPT)
}
#[must_use]
pub const fn title_tfs1_shred(lang: Lang) -> &'static str {
    pick(lang, T_TITLE_TFS1_SHRED)
}
#[must_use]
pub const fn title_tfs1_compat(lang: Lang) -> &'static str {
    pick(lang, T_TITLE_TFS1_COMPAT)
}
#[must_use]
pub const fn sos_tfs1_cancelled(lang: Lang) -> &'static str {
    pick(lang, T_SOS_TFS1_CANCELLED)
}
#[must_use]
pub const fn busy_enc_sos_tfs1(lang: Lang) -> &'static str {
    pick(lang, T_BUSY_ENC_SOS_TFS1)
}
#[must_use]
pub const fn pick_file_encrypt(lang: Lang) -> &'static str {
    pick(lang, T_PICK_FILE_ENCRYPT)
}
#[must_use]
pub const fn pw_truncated(lang: Lang) -> &'static str {
    pick(lang, T_PW_TRUNCATED)
}
#[must_use]
pub const fn vault_locked_pill(lang: Lang) -> &'static str {
    pick(lang, T_VAULT_LOCKED_PILL)
}
#[must_use]
pub const fn vault_locked_desc(lang: Lang) -> &'static str {
    pick(lang, T_VAULT_LOCKED_DESC)
}
#[must_use]
pub const fn clip_auto_cleared(lang: Lang) -> &'static str {
    pick(lang, T_CLIP_AUTO_CLEARED)
}
#[must_use]
pub const fn clip_overwritten(lang: Lang) -> &'static str {
    pick(lang, T_CLIP_OVERWRITTEN)
}
#[must_use]
pub const fn clip_retry_busy(lang: Lang) -> &'static str {
    pick(lang, T_CLIP_RETRY_BUSY)
}
#[must_use]
pub const fn idle_locked(lang: Lang) -> &'static str {
    pick(lang, T_IDLE_LOCKED)
}

#[must_use]
pub fn format_key_generated(suite: &str, fp: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Generated {suite} key in protected RAM ({fp}). Save an .ssbk backup."),
        Lang::Ru => {
            format!("Создан ключ {suite} в защищённой RAM ({fp}). Сохраните резервную копию .ssbk.")
        }
        Lang::De => format!(
            "Schlüssel {suite} im geschützten RAM erstellt ({fp}). Speichern Sie ein .ssbk-Backup."
        ),
        Lang::Fr => {
            format!("Clé {suite} générée en RAM protégée ({fp}). Enregistrez une sauvegarde .ssbk.")
        }
        Lang::Es => format!(
            "Clave {suite} generada en RAM protegida ({fp}). Guarde una copia de seguridad .ssbk."
        ),
        Lang::PtBr => {
            format!("Chave {suite} gerada na RAM protegida ({fp}). Salve um backup .ssbk.")
        }
        Lang::ZhCn => format!("已在受保护内存中生成 {suite} 密钥（{fp}）。请保存 .ssbk 备份。"),
        Lang::Ja => {
            format!("保護 RAM 内に {suite} 鍵を生成しました（{fp}）。.ssbk バックアップを保存してください。")
        }
    }
}

#[must_use]
pub fn format_overwrite_prompt(dst: &Path, lang: Lang) -> String {
    let p = dst.display();
    match lang {
        Lang::En => format!("The target file already exists and will be overwritten:\n{p}\n\nContinue overwriting?"),
        Lang::Ru => format!("Целевой файл уже существует и будет перезаписан:\n{p}\n\nПродолжить перезапись?"),
        Lang::De => format!("Die Zieldatei existiert bereits und wird überschrieben:\n{p}\n\nÜberschreiben fortsetzen?"),
        Lang::Fr => format!("Le fichier cible existe déjà et sera remplacé :\n{p}\n\nContinuer le remplacement ?"),
        Lang::Es => format!("El archivo de destino ya existe y será sobrescrito:\n{p}\n\n¿Continuar con la sobrescritura?"),
        Lang::PtBr => format!("O arquivo de destino já existe e será sobrescrito:\n{p}\n\nContinuar sobrescrevendo?"),
        Lang::ZhCn => format!("目标文件已存在并将被覆盖：\n{p}\n\n是否继续覆盖？"),
        Lang::Ja => format!("保存先ファイルは既に存在し、上書きされます:\n{p}\n\n上書きを続行しますか？"),
    }
}

#[must_use]
pub fn format_shred_prompt(
    src: &Path,
    verify_clause: &str,
    extra_warning: Option<&str>,
    lang: Lang,
) -> String {
    let p = src.display();
    let mut out = match lang {
        Lang::En => format!(
            "Permanent deletion of the original file after verification is enabled:\n{p}\n\n\
             The original will be shredded (CSPRNG + zeros + truncate + random MFT rename, bypassing Recycle Bin) ONLY after {verify_clause}.\n\
             On any error, the original file remains untouched (0 bytes modified)."
        ),
        Lang::Ru => format!(
            "Включено безвозвратное удаление исходного файла после проверки:\n{p}\n\n\
             Оригинал будет уничтожен шреддером (CSPRNG + нули + обнуление + случайное имя MFT, мимо Корзины) ТОЛЬКО после {verify_clause}.\n\
             При любой ошибке оригинал не будет затронут (0 байт)."
        ),
        Lang::De => format!(
            "Dauerhaftes Löschen der Originaldatei nach der Prüfung ist aktiviert:\n{p}\n\n\
             Das Original wird NUR nach {verify_clause} geschreddert (CSPRNG + Nullen + Kürzen + zufällige MFT-Umbenennung, ohne Papierkorb).\n\
             Bei jedem Fehler bleibt das Original vollständig unberührt (0 Bytes)."
        ),
        Lang::Fr => format!(
            "La suppression définitive du fichier source après vérification est activée :\n{p}\n\n\
             L'original sera broyé (CSPRNG + zéros + troncature + renommage MFT aléatoire, sans Corbeille) UNIQUEMENT après {verify_clause}.\n\
             En cas d'erreur, l'original reste intact (0 octet modifié)."
        ),
        Lang::Es => format!(
            "La eliminación permanente del archivo original tras verificación está activada:\n{p}\n\n\
             El original se triturará (CSPRNG + ceros + truncado + renombrado MFT aleatorio, sin Papelera) SOLO tras {verify_clause}.\n\
             Ante cualquier error, el original permanecerá intacto (0 bytes)."
        ),
        Lang::PtBr => format!(
            "A exclusão permanente do arquivo original após verificação está ativada:\n{p}\n\n\
             O original será triturado (CSPRNG + zeros + truncamento + renomeação MFT aleatória, sem Lixeira) SOMENTE após {verify_clause}.\n\
             Em caso de erro, o original permanecerá intacto (0 bytes)."
        ),
        Lang::ZhCn => format!(
            "已启用验证后永久删除原文件：\n{p}\n\n\
             仅在完成{verify_clause}后，才会通过粉碎（CSPRNG + 零填充 + 截断 + 随机 MFT 重命名，不进回收站）销毁原文件。\n\
             发生任何错误时，原文件完全不受影响（0 字节改动）。"
        ),
        Lang::Ja => format!(
            "検証後の元ファイル完全削除が有効になっています:\n{p}\n\n\
             {verify_clause}が完了した場合に限り、元ファイルを完全削除（CSPRNG + ゼロ上書き + 切り詰め + ランダム MFT 改名、ごみ箱不使用）します。\n\
             エラーが発生した場合、元ファイルには一切触れません（0 バイト）。"
        ),
    };
    if let Some(extra) = extra_warning {
        out.push('\n');
        out.push_str(extra);
    }
    out.push_str("\n\n");
    out.push_str(ssd_wear_leveling_notice(lang));
    out.push_str("\n\n");
    out.push_str(match lang {
        Lang::En => "Continue with deleting the original file?",
        Lang::Ru => "Продолжить с удалением исходного файла?",
        Lang::De => "Mit dem Löschen der Originaldatei fortfahren?",
        Lang::Fr => "Continuer avec la suppression du fichier original ?",
        Lang::Es => "¿Continuar con la eliminación del archivo original?",
        Lang::PtBr => "Continuar com a exclusão do arquivo original?",
        Lang::ZhCn => "是否继续并删除原文件？",
        Lang::Ja => "元ファイルの削除を含めて続行しますか？",
    });
    out
}

#[must_use]
pub fn format_ssbk_unlocked(own: usize, peers: usize, lang: Lang) -> String {
    match lang {
        Lang::En => {
            let own_unit = if own == 1 { "own key" } else { "own keys" };
            let peer_unit = if peers == 1 { "peer" } else { "peers" };
            format!(".ssbk vault unlocked in RAM: {own} {own_unit}, {peers} {peer_unit}.")
        }
        Lang::Ru => {
            format!(
                "Хранилище .ssbk разблокировано в RAM: своих ключей — {own}, контактов — {peers}."
            )
        }
        Lang::De => {
            let own_part = if own == 1 {
                String::from("1 eigener Schlüssel")
            } else {
                format!("{own} eigene Schlüssel")
            };
            let peer_part = if peers == 1 {
                String::from("1 Kontakt")
            } else {
                format!("{peers} Kontakte")
            };
            format!(".ssbk-Tresor im RAM entsperrt: {own_part}, {peer_part}.")
        }
        Lang::Fr => {
            let own_unit = if own <= 1 {
                "clé personnelle"
            } else {
                "clés personnelles"
            };
            let peer_unit = if peers <= 1 { "contact" } else { "contacts" };
            format!("Coffre .ssbk déverrouillé en RAM : {own} {own_unit}, {peers} {peer_unit}.")
        }
        Lang::Es => {
            let own_unit = if own == 1 {
                "clave propia"
            } else {
                "claves propias"
            };
            let peer_unit = if peers == 1 { "contacto" } else { "contactos" };
            format!("Bóveda .ssbk desbloqueada en RAM: {own} {own_unit}, {peers} {peer_unit}.")
        }
        Lang::PtBr => {
            let own_unit = if own == 1 {
                "chave própria"
            } else {
                "chaves próprias"
            };
            let peer_unit = if peers == 1 { "contato" } else { "contatos" };
            format!("Cofre .ssbk desbloqueado na RAM: {own} {own_unit}, {peers} {peer_unit}.")
        }
        Lang::ZhCn => {
            format!("已在内存中解锁 .ssbk 密钥库：自有密钥 {own} 个，联系人 {peers} 个。")
        }
        Lang::Ja => {
            format!(".ssbk キーストアを RAM に復号しました: 自分の鍵 {own} 件、連絡先 {peers} 件。")
        }
    }
}

#[must_use]
pub fn format_ssbk_exported(bytes: u64, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Authenticated .ssbk backup saved ({bytes} B)."),
        Lang::Ru => format!("Аутентифицированный бэкап .ssbk сохранён ({bytes} Б)."),
        Lang::De => format!("Authentifiziertes .ssbk-Backup gespeichert ({bytes} B)."),
        Lang::Fr => format!("Sauvegarde .ssbk authentifiée enregistrée ({bytes} o)."),
        Lang::Es => format!("Copia .ssbk autenticada guardada ({bytes} B)."),
        Lang::PtBr => format!("Backup .ssbk autenticado salvo ({bytes} B)."),
        Lang::ZhCn => format!("已保存经过认证的 .ssbk 备份（{bytes} 字节）。"),
        Lang::Ja => format!("認証済み .ssbk バックアップを保存しました（{bytes} バイト）。"),
    }
}

#[must_use]
pub fn format_ssp_encrypted(cnt: usize, shred: bool, lang: Lang) -> String {
    if shred {
        match lang {
            Lang::En => format!("File encrypted to .ssp (recipients: {cnt}); original shredded after AEAD verification."),
            Lang::Ru => format!("Файл зашифрован в .ssp (получателей: {cnt}); исходник уничтожен после проверки AEAD."),
            Lang::De => format!("Datei in .ssp verschlüsselt (Empfänger: {cnt}); Original nach AEAD-Prüfung geschreddert."),
            Lang::Fr => format!("Fichier chiffré en .ssp (destinataires : {cnt}) ; original broyé après vérification AEAD."),
            Lang::Es => format!("Archivo cifrado en .ssp (destinatarios: {cnt}); original triturado tras verificación AEAD."),
            Lang::PtBr => format!("Arquivo criptografado em .ssp (destinatários: {cnt}); original triturado após verificação AEAD."),
            Lang::ZhCn => format!("文件已加密为 .ssp（接收方：{cnt}）；AEAD 校验后原文件已粉碎。"),
            Lang::Ja => format!(".ssp に暗号化しました（受信者: {cnt}）。AEAD 検証後に元ファイルを完全削除しました。"),
        }
    } else {
        match lang {
            Lang::En => format!("File encrypted to post-quantum .ssp (recipients: {cnt})."),
            Lang::Ru => format!("Файл зашифрован в постквантовый .ssp (получателей: {cnt})."),
            Lang::De => format!("Datei in Post-Quanten-.ssp verschlüsselt (Empfänger: {cnt})."),
            Lang::Fr => format!("Fichier chiffré en .ssp post-quantique (destinataires : {cnt})."),
            Lang::Es => format!("Archivo cifrado en .ssp poscuántico (destinatarios: {cnt})."),
            Lang::PtBr => {
                format!("Arquivo criptografado em .ssp pós-quântico (destinatários: {cnt}).")
            }
            Lang::ZhCn => format!("文件已加密为后量子 .ssp（接收方：{cnt}）。"),
            Lang::Ja => format!("耐量子 .ssp に暗号化しました（受信者: {cnt}）。"),
        }
    }
}

#[must_use]
pub fn format_age_encrypted(bytes: u64, shred: bool, lang: Lang) -> String {
    if shred {
        match lang {
            Lang::En => format!("File encrypted to age-encryption.org/v1 ({bytes} B); original shredded after verification."),
            Lang::Ru => format!("Файл зашифрован в age-encryption.org/v1 ({bytes} Б); исходник уничтожен после проверки."),
            Lang::De => format!("Datei in age-encryption.org/v1 verschlüsselt ({bytes} B); Original nach Prüfung geschreddert."),
            Lang::Fr => format!("Fichier chiffré en age-encryption.org/v1 ({bytes} o) ; original broyé après vérification."),
            Lang::Es => format!("Archivo cifrado en age-encryption.org/v1 ({bytes} B); original triturado tras verificación."),
            Lang::PtBr => format!("Arquivo criptografado em age-encryption.org/v1 ({bytes} B); original triturado após verificação."),
            Lang::ZhCn => format!("文件已加密为 age-encryption.org/v1（{bytes} 字节）；验证后原文件已粉碎。"),
            Lang::Ja => format!("age-encryption.org/v1 に暗号化しました（{bytes} バイト）。検証後に元ファイルを完全削除しました。"),
        }
    } else {
        match lang {
            Lang::En => format!("File encrypted to age-encryption.org/v1 ({bytes} B)."),
            Lang::Ru => format!("Файл зашифрован в age-encryption.org/v1 ({bytes} Б)."),
            Lang::De => format!("Datei in age-encryption.org/v1 verschlüsselt ({bytes} B)."),
            Lang::Fr => format!("Fichier chiffré en age-encryption.org/v1 ({bytes} o)."),
            Lang::Es => format!("Archivo cifrado en age-encryption.org/v1 ({bytes} B)."),
            Lang::PtBr => format!("Arquivo criptografado em age-encryption.org/v1 ({bytes} B)."),
            Lang::ZhCn => format!("文件已加密为 age-encryption.org/v1（{bytes} 字节）。"),
            Lang::Ja => format!("age-encryption.org/v1 に暗号化しました（{bytes} バイト）。"),
        }
    }
}

#[must_use]
pub fn format_sos_tfs1_encrypted(bytes: u64, shred: bool, lang: Lang) -> String {
    if shred {
        match lang {
            Lang::En => format!("Created compatible SendOtherSocials TFS1 ({bytes} B, no MAC); original shredded after header, size, and ciphertext SHA-256 verification."),
            Lang::Ru => format!("Создан совместимый SendOtherSocials TFS1 ({bytes} Б, без MAC); исходник уничтожен после проверки заголовка, размера и SHA-256 шифротекста."),
            Lang::De => format!("Kompatibles SendOtherSocials TFS1 erstellt ({bytes} B, ohne MAC); Original nach Header-, Größen- und Chiffretext-SHA-256-Prüfung geschreddert."),
            Lang::Fr => format!("SendOtherSocials TFS1 compatible créé ({bytes} o, sans MAC) ; original broyé après vérification de l'en-tête, de la taille et du SHA-256 du chiffré."),
            Lang::Es => format!("Creado SendOtherSocials TFS1 compatible ({bytes} B, sin MAC); original triturado tras verificar cabecera, tamaño y SHA-256 del texto cifrado."),
            Lang::PtBr => format!("Criado SendOtherSocials TFS1 compatível ({bytes} B, sem MAC); original triturado após verificar cabeçalho, tamanho e SHA-256 do texto cifrado."),
            Lang::ZhCn => format!("已创建兼容的 SendOtherSocials TFS1（{bytes} 字节，无 MAC）；验证头、大小和密文 SHA-256 后原文件已粉碎。"),
            Lang::Ja => format!("互換 SendOtherSocials TFS1 を作成しました（{bytes} バイト、MAC なし）。ヘッダー・サイズ・暗号文 SHA-256 の検証後に元ファイルを完全削除しました。"),
        }
    } else {
        match lang {
            Lang::En => {
                format!("Created compatible SendOtherSocials TFS1 container ({bytes} B, no MAC).")
            }
            Lang::Ru => {
                format!("Создан совместимый контейнер SendOtherSocials TFS1 ({bytes} Б, без MAC).")
            }
            Lang::De => format!(
                "Kompatibler SendOtherSocials-TFS1-Container erstellt ({bytes} B, ohne MAC)."
            ),
            Lang::Fr => {
                format!("Conteneur compatible SendOtherSocials TFS1 créé ({bytes} o, sans MAC).")
            }
            Lang::Es => {
                format!("Creado contenedor compatible SendOtherSocials TFS1 ({bytes} B, sin MAC).")
            }
            Lang::PtBr => {
                format!("Contêiner compatível SendOtherSocials TFS1 criado ({bytes} B, sem MAC).")
            }
            Lang::ZhCn => {
                format!("已创建兼容的 SendOtherSocials TFS1 容器（{bytes} 字节，无 MAC）。")
            }
            Lang::Ja => format!(
                "互換 SendOtherSocials TFS1 コンテナを作成しました（{bytes} バイト、MAC なし）。"
            ),
        }
    }
}

#[must_use]
pub fn format_peer_added(alias: &str, fp: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Peer \"{alias}\" added ({fp})."),
        Lang::Ru => format!("Контакт «{alias}» добавлен ({fp})."),
        Lang::De => format!("Kontakt „{alias}“ hinzugefügt ({fp})."),
        Lang::Fr => format!("Contact « {alias} » ajouté ({fp})."),
        Lang::Es => format!("Contacto «{alias}» añadido ({fp})."),
        Lang::PtBr => format!("Contato \"{alias}\" adicionado ({fp})."),
        Lang::ZhCn => format!("已添加联系人“{alias}”（{fp}）。"),
        Lang::Ja => format!("連絡先「{alias}」を追加しました（{fp}）。"),
    }
}

#[must_use]
pub fn format_vault_unlocked_pill(own: usize, peers: usize, lang: Lang) -> String {
    match lang {
        Lang::En => {
            let k = if own == 1 { "key" } else { "keys" };
            let p = if peers == 1 { "peer" } else { "peers" };
            format!("PQ RAM • {own} {k} / {peers} {p}")
        }
        Lang::Ru => format!("PQ в RAM • {own} ключ. / {peers} конт."),
        Lang::De => format!("PQ RAM • {own} eig. / {peers} Kont."),
        Lang::Fr => {
            let k = if own <= 1 { "clé" } else { "clés" };
            format!("PQ RAM • {own} {k} / {peers} cont.")
        }
        Lang::Es => format!("PQ RAM • {own} cl. / {peers} cont."),
        Lang::PtBr => format!("PQ RAM • {own} ch. / {peers} cont."),
        Lang::ZhCn => format!("PQ 内存 • {own} 密钥 / {peers} 联系人"),
        Lang::Ja => format!("PQ RAM • 鍵{own} / 相手{peers}"),
    }
}

#[must_use]
pub fn format_vault_unlocked_desc(
    own: usize,
    peers: usize,
    replay: usize,
    first_fp: &str,
    lang: Lang,
) -> String {
    match lang {
        Lang::En => format!(
            "PQ vault unlocked in RAM (VirtualLock)\nOwn keys: {own} | Peers (.sspk): {peers} | Replay cache: {replay}\nFingerprint: {first_fp}"
        ),
        Lang::Ru => format!(
            "Хранилище PQ разблокировано в RAM (VirtualLock)\nСвоих ключей: {own} | Контактов (.sspk): {peers} | Replay-кэш: {replay}\nОтпечаток: {first_fp}"
        ),
        Lang::De => format!(
            "PQ-Tresor im RAM entsperrt (VirtualLock)\nEigene Schlüssel: {own} | Kontakte (.sspk): {peers} | Replay-Cache: {replay}\nFingerabdruck: {first_fp}"
        ),
        Lang::Fr => format!(
            "Coffre PQ déverrouillé en RAM (VirtualLock)\nClés propres : {own} | Contacts (.sspk) : {peers} | Cache rejeu : {replay}\nEmpreinte : {first_fp}"
        ),
        Lang::Es => format!(
            "Bóveda PQ desbloqueada en RAM (VirtualLock)\nClaves propias: {own} | Contactos (.sspk): {peers} | Caché replay: {replay}\nHuella: {first_fp}"
        ),
        Lang::PtBr => format!(
            "Cofre PQ desbloqueado na RAM (VirtualLock)\nChaves próprias: {own} | Contatos (.sspk): {peers} | Cache replay: {replay}\nImpressão digital: {first_fp}"
        ),
        Lang::ZhCn => format!(
            "PQ 密钥库已在内存中解锁 (VirtualLock)\n自有密钥：{own} | 联系人 (.sspk)：{peers} | 重放缓存：{replay}\n指纹：{first_fp}"
        ),
        Lang::Ja => format!(
            "PQ キーストアを RAM 内に復号済み (VirtualLock)\n自分の鍵: {own} | 連絡先 (.sspk): {peers} | リプレイキャッシュ: {replay}\nフィンガープリント: {first_fp}"
        ),
    }
}
