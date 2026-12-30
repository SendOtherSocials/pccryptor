//! Built-in offline Top-8 localization for `pccryptor-cli` (`BLK-15A`, `DEC-025`, `v2.3.0`).
//!
//! Preserves all machine-readable flags, exit codes (`0`/`1`/`2`/`130`), and secret non-echo
//! guarantees (`CRT6-L04`/`CRT10-L01`), with `0` Cyrillic leakage in all 7 non-Russian locales.

use std::sync::atomic::{AtomicU8, Ordering};

use pccryptor_core::{
    format_archive_error, format_crypto_error, localize_io_error_text,
    localize_zip_archive_error_text, pick, ssd_wear_leveling_notice, ArchiveError, CryptoError,
    Lang, ZipError,
};

static CLI_ACTIVE_LANG: AtomicU8 = AtomicU8::new(0);

const fn lang_to_u8(lang: Lang) -> u8 {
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

const fn u8_to_lang(v: u8) -> Lang {
    match v {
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

/// Sets the active CLI output language for this process.
pub fn set_cli_lang(lang: Lang) {
    CLI_ACTIVE_LANG.store(lang_to_u8(lang), Ordering::Relaxed);
}

/// Returns the active CLI output language for this process.
#[must_use]
pub fn cli_lang() -> Lang {
    u8_to_lang(CLI_ACTIVE_LANG.load(Ordering::Relaxed))
}

/// Prefix for CLI error lines on `stderr`.
#[must_use]
pub const fn err_prefix(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "Error:",
            "Ошибка:",
            "Fehler:",
            "Erreur :",
            "Error:",
            "Erro:",
            "错误：",
            "エラー：",
        ],
    )
}

/// Formats a CLI error line with clean locale-appropriate spacing after the colon
/// (no extra ASCII space after fullwidth `：` in `zh-CN` / `ja`, `KB-15A-01`).
#[must_use]
pub fn format_err_line(msg: &str, lang: Lang) -> String {
    let pfx = err_prefix(lang);
    if matches!(lang, Lang::ZhCn | Lang::Ja) {
        format!("{pfx}{msg}")
    } else {
        format!("{pfx} {msg}")
    }
}

/// Prefix for CLI informational notices on `stderr`.
#[must_use]
pub const fn notice_prefix(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "Notice:",
            "Примечание:",
            "Hinweis:",
            "Remarque :",
            "Nota:",
            "Aviso:",
            "提示：",
            "注意：",
        ],
    )
}

/// Formats a CLI notice line with clean locale-appropriate spacing after the colon.
#[must_use]
pub fn format_notice_line(msg: &str, lang: Lang) -> String {
    let pfx = notice_prefix(lang);
    if matches!(lang, Lang::ZhCn | Lang::Ja) {
        format!("{pfx}{msg}")
    } else {
        format!("{pfx} {msg}")
    }
}

/// Localized byte unit (`0, 1, 2..4, 5+, 11, 21, 22`) for CLI outputs (`CRT18-S1-01`).
#[must_use]
pub const fn plural_bytes_u64(n: u64, lang: Lang) -> &'static str {
    match lang {
        Lang::En | Lang::Es | Lang::PtBr => {
            if n == 1 {
                "byte"
            } else {
                "bytes"
            }
        }
        Lang::Ru => {
            let rem100 = n % 100;
            if rem100 >= 11 && rem100 <= 14 {
                "байт"
            } else {
                match n % 10 {
                    2..=4 => "байта",
                    _ => "байт",
                }
            }
        }
        Lang::De => {
            if n == 1 {
                "Byte"
            } else {
                "Bytes"
            }
        }
        Lang::Fr => {
            if n <= 1 {
                "octet"
            } else {
                "octets"
            }
        }
        Lang::ZhCn => "字节",
        Lang::Ja => "バイト",
    }
}

/// Localized 128-byte cipher block unit (`0, 1, 2..4, 5+, 11, 21, 22`) for CLI outputs (`CRT18-S1-01`).
#[must_use]
pub const fn plural_blocks(n: u64, lang: Lang) -> &'static str {
    match lang {
        Lang::En => {
            if n == 1 {
                "block"
            } else {
                "blocks"
            }
        }
        Lang::Ru => {
            let rem100 = n % 100;
            if rem100 >= 11 && rem100 <= 14 {
                "блоков"
            } else {
                match n % 10 {
                    1 => "блок",
                    2..=4 => "блока",
                    _ => "блоков",
                }
            }
        }
        Lang::De => {
            if n == 1 {
                "Block"
            } else {
                "Blöcke"
            }
        }
        Lang::Fr => {
            if n <= 1 {
                "bloc"
            } else {
                "blocs"
            }
        }
        Lang::Es => {
            if n == 1 {
                "bloque"
            } else {
                "bloques"
            }
        }
        Lang::PtBr => {
            if n == 1 {
                "bloco"
            } else {
                "blocos"
            }
        }
        Lang::ZhCn => "块",
        Lang::Ja => "ブロック",
    }
}

/// Interactive password prompt (`Enter password: `).
#[must_use]
pub const fn prompt_enter_password(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "Enter password: ",
            "Введите пароль: ",
            "Passwort eingeben: ",
            "Saisissez le mot de passe : ",
            "Ingrese la contraseña: ",
            "Digite a senha: ",
            "请输入密码：",
            "パスワードを入力：",
        ],
    )
}

/// Interactive confirmation prompt (`Confirm password: `).
#[must_use]
pub const fn prompt_confirm_password(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "Confirm password: ",
            "Подтвердите пароль: ",
            "Passwort bestätigen: ",
            "Confirmez le mot de passe : ",
            "Confirme la contraseña: ",
            "Confirme a senha: ",
            "请确认密码：",
            "パスワードを再入力：",
        ],
    )
}

/// Error message when interactive password confirmation does not match.
#[must_use]
pub const fn err_passwords_mismatch(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "passwords do not match",
            "пароли не совпадают",
            "Passwörter stimmen nicht überein",
            "les mots de passe ne correspondent pas",
            "las contraseñas no coinciden",
            "as senhas não coincidem",
            "两次输入的密码不一致",
            "パスワードが一致しません",
        ],
    )
}

/// Error message when an invalid `--lang` value is passed (never echoes user input).
#[must_use]
pub const fn err_invalid_lang(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "unsupported --lang value (supported: en, ru, de, fr, es, pt-BR, zh-CN, ja)",
            "неподдерживаемое значение --lang (доступны: en, ru, de, fr, es, pt-BR, zh-CN, ja)",
            "nicht unterstützter --lang-Wert (unterstützt: en, ru, de, fr, es, pt-BR, zh-CN, ja)",
            "valeur --lang non prise en charge (disponibles : en, ru, de, fr, es, pt-BR, zh-CN, ja)",
            "valor --lang no compatible (compatibles: en, ru, de, fr, es, pt-BR, zh-CN, ja)",
            "valor --lang não suportado (suportados: en, ru, de, fr, es, pt-BR, zh-CN, ja)",
            "不支持的 --lang 值（支持：en, ru, de, fr, es, pt-BR, zh-CN, ja）",
            "未対応の --lang 値です（対応：en, ru, de, fr, es, pt-BR, zh-CN, ja）",
        ],
    )
}

/// Error message when command-line arguments contain invalid UTF-8 / unpaired surrogates.
#[must_use]
pub const fn err_invalid_utf8_arg(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "command-line argument contains invalid UTF-8 / unpaired UTF-16 surrogates.",
            "аргумент командной строки содержит недопустимый UTF-8 / непарный суррогат UTF-16.",
            "Befehlszeilenargument enthält ungültiges UTF-8 / ungepaarte UTF-16-Surrogate.",
            "l'argument de ligne de commande contient un encodage UTF-8 invalide.",
            "el argumento de línea de comandos contiene UTF-8 no válido.",
            "o argumento de linha de comando contém UTF-8 inválido.",
            "命令行参数包含无效的 UTF-8 或未配对的 UTF-16 代理项。",
            "コマンドライン引数に無効な UTF-8 または不正な UTF-16 サロゲートが含まれています。",
        ],
    )
}

/// Error message when a forbidden password flag (`--password` / `-p` / etc.) is passed on argv.
#[must_use]
pub const fn err_forbidden_password_arg(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "passing passwords or secrets via command-line arguments is forbidden for security; use interactive prompt, --password-stdin, --password-file, or --password-env",
            "передача паролей или секретов через аргументы командной строки запрещена в целях безопасности; используйте интерактивный ввод, --password-stdin, --password-file или --password-env",
            "die Übergabe von Passwörtern oder Geheimnissen über Befehlszeilenargumente ist aus Sicherheitsgründen verboten; nutzen Sie interaktive Eingabe, --password-stdin, --password-file oder --password-env",
            "la transmission de mots de passe ou secrets via la ligne de commande est interdite par sécurité ; utilisez la saisie interactive, --password-stdin, --password-file ou --password-env",
            "pasar contraseñas o secretos por argumentos de línea de comandos está prohibido por seguridad; use entrada interactiva, --password-stdin, --password-file o --password-env",
            "passar senhas ou segredos por argumentos de linha de comando é proibido por segurança; use entrada interativa, --password-stdin, --password-file ou --password-env",
            "出于安全原因，禁止通过命令行参数传递密码或机密；请使用交互输入、--password-stdin、--password-file 或 --password-env",
            "セキュリティ上の理由により、コマンドライン引数でパスワードや機密を渡すことは禁止されています。対話入力、--password-stdin、--password-file、または --password-env を使用してください",
        ],
    )
}

/// Error message for unknown subcommand.
#[must_use]
pub const fn err_unknown_subcommand(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "unknown subcommand. Run 'pccryptor-cli --help' for usage.",
            "неизвестная подкоманда. Запустите 'pccryptor-cli --help' для справки.",
            "unbekannter Unterbefehl. Führen Sie 'pccryptor-cli --help' für Hilfe aus.",
            "sous-commande inconnue. Exécutez 'pccryptor-cli --help' pour l'aide.",
            "subcomando desconocido. Ejecute 'pccryptor-cli --help' para ver el uso.",
            "subcomando desconhecido. Execute 'pccryptor-cli --help' para ver o uso.",
            "未知子命令。请运行 'pccryptor-cli --help' 查看用法。",
            "不明なサブコマンドです。使い方は 'pccryptor-cli --help' を実行してください。",
        ],
    )
}

/// Redacted unknown option error (never echoes raw option value, `CRT10-L01`).
#[must_use]
pub fn err_unknown_option(context: Option<&str>, lang: Lang) -> String {
    context.map_or_else(
        || {
            String::from(pick(
                lang,
                [
                    "unknown option '<REDACTED>'. Run 'pccryptor-cli --help' for usage.",
                    "неизвестная опция '<REDACTED>'. Запустите 'pccryptor-cli --help' для справки.",
                    "unbekannte Option '<REDACTED>'. Führen Sie 'pccryptor-cli --help' aus.",
                    "option inconnue '<REDACTED>'. Exécutez 'pccryptor-cli --help' pour l'aide.",
                    "opción desconocida '<REDACTED>'. Ejecute 'pccryptor-cli --help' para ver el uso.",
                    "opção desconhecida '<REDACTED>'. Execute 'pccryptor-cli --help' para ver o uso.",
                    "未知选项 '<REDACTED>'。请运行 'pccryptor-cli --help' 查看用法。",
                    "不明なオプション '<REDACTED>' です。'pccryptor-cli --help' を実行してください。",
                ],
            ))
        },
        |ctx| match lang {
            Lang::En => format!("unknown option '<REDACTED>' for {ctx}. Run 'pccryptor-cli --help' for usage."),
            Lang::Ru => format!("неизвестная опция '<REDACTED>' для {ctx}. Запустите 'pccryptor-cli --help' для справки."),
            Lang::De => format!("unbekannte Option '<REDACTED>' für {ctx}. Führen Sie 'pccryptor-cli --help' aus."),
            Lang::Fr => format!("option inconnue '<REDACTED>' pour {ctx}. Exécutez 'pccryptor-cli --help'."),
            Lang::Es => format!("opción desconocida '<REDACTED>' para {ctx}. Ejecute 'pccryptor-cli --help'."),
            Lang::PtBr => format!("opção desconhecida '<REDACTED>' para {ctx}. Execute 'pccryptor-cli --help'."),
            Lang::ZhCn => format!("{ctx} 的未知选项 '<REDACTED>'。请运行 'pccryptor-cli --help' 查看用法。"),
            Lang::Ja => format!("{ctx} の不明なオプション '<REDACTED>' です。'pccryptor-cli --help' を実行してください。"),
        },
    )
}

/// Honest cancellation status messages across all 8 locales (`EXT-17`).
#[must_use]
pub const fn cancel_message(kind: u8, lang: Lang) -> &'static str {
    match kind {
        0 => pick(
            lang,
            [
                "Cancelled: operation aborted cleanly (0 temporary or partial files left).",
                "Отменено: операция корректно прервана (осталось 0 временных или неполных файлов).",
                "Abgebrochen: Vorgang sauber beendet (0 temporäre oder unvollständige Dateien verblieben).",
                "Annulé : opération interrompue proprement (0 fichier temporaire ou partiel restant).",
                "Cancelado: operación detenida limpiamente (0 archivos temporales o parciales).",
                "Cancelado: operação encerrada de forma limpa (0 arquivos temporários ou parciais).",
                "已取消：操作已安全中止（未留下任何临时或残缺文件）。",
                "キャンセル済み：操作を安全に中断しました（一時ファイル・不完全ファイル 0 件）。",
            ],
        ),
        1 => pick(
            lang,
            [
                "Cancelled: batch operation interrupted (0 temporary files left); already-committed output files remain on disk — verify destination directory state.",
                "Отменено: пакетная операция прервана (0 временных файлов); уже записанные файлы остались на диске — проверьте папку назначения.",
                "Abgebrochen: Stapelvorgang unterbrochen (0 temporäre Dateien); bereits abgeschlossene Ausgabedateien bleiben erhalten — Zielordner prüfen.",
                "Annulé : traitement par lot interrompu (0 fichier temporaire) ; les fichiers déjà validés restent sur disque — vérifiez le dossier cible.",
                "Cancelado: operación por lotes interrumpida (0 archivos temporales); los archivos ya confirmados permanecen en disco — revise el destino.",
                "Cancelado: operação em lote interrompida (0 arquivos temporários); arquivos já confirmados permanecem no disco — verifique a pasta de destino.",
                "已取消：批量操作已中断（无临时文件残留）；已提交的输出文件仍保留在磁盘上，请检查目标文件夹状态。",
                "キャンセル済み：一括処理を中断しました（一時ファイル 0 件）。確定済みの出力ファイルはディスクに残っているため保存先を確認してください。",
            ],
        ),
        _ => pick(
            lang,
            [
                "Cancelled: --shred-source operation interrupted (0 temporary files left); already-committed encrypted outputs remain on disk and source file status must be verified.",
                "Отменено: операция --shred-source прервана (0 временных файлов); уже записанные зашифрованные файлы остались на диске — проверьте состояние исходников.",
                "Abgebrochen: --shred-source-Vorgang unterbrochen (0 temporäre Dateien); bereits gespeicherte Ausgaben bleiben erhalten — Quelldateistatus prüfen.",
                "Annulé : opération --shred-source interrompue (0 fichier temporaire) ; les sorties déjà enregistrées restent sur disque — vérifiez l'état des sources.",
                "Cancelado: operación --shred-source interrumpida (0 archivos temporales); las salidas ya guardadas permanecen en disco — verifique los archivos de origen.",
                "Cancelado: operação --shred-source interrompida (0 arquivos temporários); saídas já gravadas permanecem no disco — verifique os arquivos de origem.",
                "已取消：--shred-source 操作已中断（无临时文件残留）；已提交的加密输出仍保留在磁盘上，请检查源文件状态。",
                "キャンセル済み：--shred-source 操作を中断しました（一時ファイル 0 件）。確定済みの暗号化出力はディスクに残っているため元ファイルの状態を確認してください。",
            ],
        ),
    }
}

/// CLI storage boundary notice printed alongside `--shred-source`.
#[must_use]
pub fn shred_storage_notice_line(lang: Lang) -> String {
    if lang == Lang::En {
        String::from(
            "Notice: Best-effort shredding only — SSD/NVMe wear-leveling, small NTFS resident files, VSS, and cloud sync folders (OneDrive/Dropbox) may retain prior copies. Use Ctrl+N / Secure Explorer in RAM for zero SSD footprint.",
        )
    } else {
        format_notice_line(ssd_wear_leveling_notice(lang), lang)
    }
}

/// Localized weak legacy PKWARE `ZipCrypto` warning for `extract-entry --allow-weak-zipcrypto` (`CRT11-L02`).
#[must_use]
pub fn warn_weak_zipcrypto_extracted(entry: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Warning: extracted entry '{entry}' used weak legacy PKWARE ZipCrypto encryption. Re-encrypt sensitive data in a TFS2 container."),
        Lang::Ru => format!("Предупреждение: извлечённая запись '{entry}' использовала устаревшее слабое шифрование PKWARE ZipCrypto. Перешифруйте данные в контейнер TFS2."),
        Lang::De => format!("Warnung: Der extrahierte Eintrag '{entry}' nutzte schwache PKWARE-ZipCrypto-Verschlüsselung. Sensible Daten in TFS2 neu verschlüsseln."),
        Lang::Fr => format!("Avertissement : l'entrée extraite '{entry}' utilisait le chiffrement faible PKWARE ZipCrypto. Rechiffrez les données dans un conteneur TFS2."),
        Lang::Es => format!("Advertencia: la entrada extraída '{entry}' usaba el cifrado débil PKWARE ZipCrypto. Vuelva a cifrar los datos en un contenedor TFS2."),
        Lang::PtBr => format!("Aviso: a entrada extraída '{entry}' usava criptografia fraca PKWARE ZipCrypto. Recriptografe os dados em um contêiner TFS2."),
        Lang::ZhCn => format!("警告：提取的条目 '{entry}' 使用了较弱的旧版 PKWARE ZipCrypto 加密。建议将敏感数据重新加密到 TFS2 容器中。"),
        Lang::Ja => format!("警告：展開されたエントリ '{entry}' は脆弱なレガシー PKWARE ZipCrypto 暗号化を使用していました。機密データは TFS2 コンテナで再暗号化してください。"),
    }
}

/// Error message when an option requires a value (`option '<FLAG>' requires a value`).
#[must_use]
pub fn err_missing_option_value(flag: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("option '{flag}' requires a value"),
        Lang::Ru => format!("опция '{flag}' требует значение"),
        Lang::De => format!("Option '{flag}' erfordert einen Wert"),
        Lang::Fr => format!("l'option '{flag}' requiert une valeur"),
        Lang::Es => format!("la opción '{flag}' requiere un valor"),
        Lang::PtBr => format!("a opção '{flag}' requer um valor"),
        Lang::ZhCn => format!("选项 '{flag}' 需要一个值"),
        Lang::Ja => format!("オプション '{flag}' には値が必要です"),
    }
}

/// Progress bar prefix label.
#[must_use]
pub const fn progress_label(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "Progress",
            "Прогресс",
            "Fortschritt",
            "Progression",
            "Progreso",
            "Progresso",
            "进度",
            "進捗",
        ],
    )
}

const fn ru_plural(
    n: u64,
    one: &'static str,
    few: &'static str,
    many: &'static str,
) -> &'static str {
    let mod100 = n % 100;
    let mod10 = n % 10;
    if matches!(mod100, 11..=14) {
        many
    } else if mod10 == 1 {
        one
    } else if matches!(mod10, 2..=4) {
        few
    } else {
        many
    }
}

/// Localized warning when shredding sources encrypted in legacy unauthenticated TFS1.
#[must_use]
pub const fn warn_legacy_tfs1_no_mac_shred(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "Warning: legacy TFS1 format lacks a MAC tag (verified header, exact padded size, and constant-time on-disk ciphertext SHA-256; use TFS2 for authenticated MAC verification).",
            "Предупреждение: устаревший формат TFS1 не имеет тега MAC (проверены заголовок, точный размер и SHA-256 шифротекста на диске; используйте TFS2 для аутентификации MAC).",
            "Warnung: Das veraltete TFS1-Format besitzt kein MAC-Tag (Header, exakte Größe und SHA-256 geprüft; nutzen Sie TFS2 für MAC-Authentifizierung).",
            "Avertissement : le format TFS1 hérité ne possède pas de balise MAC (en-tête, taille et SHA-256 vérifiés ; utilisez TFS2 pour l'authentification MAC).",
            "Advertencia: el formato TFS1 heredado carece de etiqueta MAC (se verificó cabecera, tamaño exacto y SHA-256; use TFS2 para verificación MAC).",
            "Aviso: o formato TFS1 legado não possui tag MAC (cabeçalho, tamanho exato e SHA-256 verificados; use TFS2 para verificação MAC).",
            "警告：旧版 TFS1 格式缺少 MAC 校验标签（已校验文件头、精确长度及磁盘密文 SHA-256；建议改用 TFS2 以启用 MAC 认证）。",
            "警告：レガシー TFS1 形式には MAC タグがありません（ヘッダー・サイズ・ディスク上暗号文の SHA-256 を検証済み。MAC 認証には TFS2 を使用してください）。",
        ],
    )
}

/// Localized warning for `sos-tfs1` encryption without MAC tag.
#[must_use]
pub const fn warn_sos_tfs1_no_mac(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "Warning: sos-tfs1 compatibility format has NO MAC tag. Use TFS2 or .ssp for new backups.",
            "Предупреждение: формат совместимости sos-tfs1 не имеет тега MAC. Используйте TFS2 или .ssp для новых резервных копий.",
            "Warnung: Das Kompatibilitätsformat sos-tfs1 hat kein MAC-Tag. Nutzen Sie TFS2 oder .ssp für neue Backups.",
            "Avertissement : le format de compatibilité sos-tfs1 n'a pas de balise MAC. Utilisez TFS2 ou .ssp pour les nouvelles sauvegardes.",
            "Advertencia: el formato compatible sos-tfs1 no tiene etiqueta MAC. Use TFS2 o .ssp para nuevas copias.",
            "Aviso: o formato de compatibilidade sos-tfs1 não possui tag MAC. Use TFS2 ou .ssp para novos backups.",
            "警告：sos-tfs1 兼容格式没有 MAC 标签。新建备份请使用 TFS2 或 .ssp。",
            "警告：sos-tfs1 互換形式には MAC タグがありません。新しいバックアップには TFS2 または .ssp を使用してください。",
        ],
    )
}

/// Localized warning for `sos-tfs1` decryption without MAC tag.
#[must_use]
pub const fn warn_sos_tfs1_decrypt_no_mac(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "Warning: SendOtherSocials legacy TFS1 format has no MAC tag (verified via ZIP integrity only).",
            "Предупреждение: устаревший формат SendOtherSocials TFS1 не имеет тега MAC (проверена только целостность ZIP).",
            "Warnung: Das veraltete SendOtherSocials-TFS1-Format hat kein MAC-Tag (nur ZIP-Integrität geprüft).",
            "Avertissement : le format SendOtherSocials TFS1 hérité n'a pas de balise MAC (seule l'intégrité ZIP est vérifiée).",
            "Advertencia: el formato SendOtherSocials TFS1 heredado no tiene etiqueta MAC (solo se verificó la integridad ZIP).",
            "Aviso: o formato SendOtherSocials TFS1 legado não possui tag MAC (verificado apenas pela integridade ZIP).",
            "警告：SendOtherSocials 旧版 TFS1 格式无 MAC 标签（仅校验了 ZIP 完整性）。",
            "警告：SendOtherSocials レガシー TFS1 形式には MAC タグがありません（ZIP 整合性のみ検証）。",
        ],
    )
}

/// Localized warning when verifying legacy TFS1 files without MAC.
#[must_use]
pub fn warn_verify_legacy_tfs1(count: u64, lang: Lang) -> String {
    match lang {
        Lang::En => {
            if count == 1 {
                String::from(
                    "Warning: 1 file is legacy TFS1 (header/size valid, but no MAC tag to verify password).",
                )
            } else {
                format!(
                    "Warning: {count} files are legacy TFS1 (header/size valid, but no MAC tag to verify password)."
                )
            }
        }
        Lang::Ru => {
            let noun = ru_plural(
                count,
                "файл — устаревший",
                "файла — устаревшие",
                "файлов — устаревшие",
            );
            format!(
                "Предупреждение: {count} {noun} TFS1 (заголовок и размер корректны, но тега MAC для проверки пароля нет)."
            )
        }
        Lang::De => {
            if count == 1 {
                String::from(
                    "Warnung: 1 Datei ist veraltetes TFS1 (Header/Größe gültig, aber kein MAC-Tag zur Passwortprüfung).",
                )
            } else {
                format!(
                    "Warnung: {count} Dateien sind veraltete TFS1 (Header/Größe gültig, aber kein MAC-Tag zur Passwortprüfung)."
                )
            }
        }
        Lang::Fr => {
            if count <= 1 {
                format!(
                    "Avertissement : {count} fichier est au format TFS1 hérité (en-tête/taille valides, sans MAC pour vérifier le mot de passe)."
                )
            } else {
                format!(
                    "Avertissement : {count} fichiers sont au format TFS1 hérité (en-tête/taille valides, sans MAC pour vérifier le mot de passe)."
                )
            }
        }
        Lang::Es => {
            if count == 1 {
                String::from(
                    "Advertencia: 1 archivo es TFS1 heredado (cabecera/tamaño válidos, pero sin etiqueta MAC para verificar la contraseña).",
                )
            } else {
                format!(
                    "Advertencia: {count} archivos son TFS1 heredados (cabecera/tamaño válidos, pero sin etiqueta MAC para verificar la contraseña)."
                )
            }
        }
        Lang::PtBr => {
            if count == 1 {
                String::from(
                    "Aviso: 1 arquivo é TFS1 legado (cabeçalho/tamanho válidos, mas sem tag MAC para verificar a senha).",
                )
            } else {
                format!(
                    "Aviso: {count} arquivos são TFS1 legados (cabeçalho/tamanho válidos, mas sem tag MAC para verificar a senha)."
                )
            }
        }
        Lang::ZhCn => format!(
            "警告：{count} 个文件为旧版 TFS1（文件头与大小有效，但无 MAC 标签可验证密码）。"
        ),
        Lang::Ja => format!(
            "警告：{count} 件のファイルはレガシー TFS1 です（ヘッダーとサイズは有効ですが、パスワード検証用の MAC タグがありません）。"
        ),
    }
}

/// Localized error when `--require-mac` rejects unauthenticated legacy TFS1 files.
#[must_use]
pub const fn err_require_mac_rejected(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "Error: --require-mac rejected unauthenticated legacy TFS1 file(s).",
            "Ошибка: --require-mac отклонил неаутентифицированные устаревшие файлы TFS1.",
            "Fehler: --require-mac hat unauthentifizierte veraltete TFS1-Dateien abgelehnt.",
            "Erreur : --require-mac a rejeté des fichiers TFS1 hérités non authentifiés.",
            "Error: --require-mac rechazó archivos TFS1 heredados sin autenticar.",
            "Erro: --require-mac recusou arquivos TFS1 legados não autenticados.",
            "错误：--require-mac 已拒绝未认证的旧版 TFS1 文件。",
            "エラー：--require-mac により未認証のレガシー TFS1 ファイルが拒否されました。",
        ],
    )
}

/// Localized error when `decrypt` encounters an SSP1 container that requires `pq decrypt`.
#[must_use]
pub const fn err_ssp1_needs_pq_decrypt(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "Error: SSP1 (.ssp) container requires Post-Quantum keys. Use: pccryptor-cli pq decrypt <INPUT> <OUTPUT> --vault <VAULT.ssbk>",
            "Ошибка: контейнер SSP1 (.ssp) требует постквантовые ключи. Используйте: pccryptor-cli pq decrypt <ВХОД> <ВЫХОД> --vault <СЕЙФ.ssbk>",
            "Fehler: SSP1-Container (.ssp) erfordert Post-Quanten-Schlüssel. Nutzen Sie: pccryptor-cli pq decrypt <QUELLE> <ZIEL> --vault <TRESOR.ssbk>",
            "Erreur : le conteneur SSP1 (.ssp) requiert des clés post-quantiques. Utilisez : pccryptor-cli pq decrypt <SOURCE> <CIBLE> --vault <COFFRE.ssbk>",
            "Error: el contenedor SSP1 (.ssp) requiere claves poscuánticas. Use: pccryptor-cli pq decrypt <ENTRADA> <SALIDA> --vault <BÓVEDA.ssbk>",
            "Erro: o contêiner SSP1 (.ssp) requer chaves pós-quânticas. Use: pccryptor-cli pq decrypt <ENTRADA> <SAÍDA> --vault <COFRE.ssbk>",
            "错误：SSP1（.ssp）容器需要后量子密钥。请使用：pccryptor-cli pq decrypt <输入> <输出> --vault <密钥库.ssbk>",
            "エラー：SSP1（.ssp）コンテナには耐量子鍵が必要です。次を使用してください：pccryptor-cli pq decrypt <入力> <出力> --vault <保管庫.ssbk>",
        ],
    )
}

/// Localized error when opening an SSP1 archive without `--vault`.
#[must_use]
pub const fn err_ssp1_needs_vault(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "Error: SSP1 (.ssp) container requires --vault <VAULT.ssbk>.",
            "Ошибка: контейнер SSP1 (.ssp) требует --vault <СЕЙФ.ssbk>.",
            "Fehler: SSP1-Container (.ssp) erfordert --vault <TRESOR.ssbk>.",
            "Erreur : le conteneur SSP1 (.ssp) requiert --vault <COFFRE.ssbk>.",
            "Error: el contenedor SSP1 (.ssp) requiere --vault <BÓVEDA.ssbk>.",
            "Erro: o contêiner SSP1 (.ssp) requer --vault <COFRE.ssbk>.",
            "错误：SSP1（.ssp）容器需要 --vault <密钥库.ssbk>。",
            "エラー：SSP1（.ssp）コンテナには --vault <保管庫.ssbk> が必要です。",
        ],
    )
}

/// Localized error when an archive entry is not found during `extract-entry`.
#[must_use]
pub fn err_archive_entry_not_found(entry: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Error: archive entry '{entry}' not found."),
        Lang::Ru => format!("Ошибка: запись архива '{entry}' не найдена."),
        Lang::De => format!("Fehler: Archiveintrag '{entry}' nicht gefunden."),
        Lang::Fr => format!("Erreur : entrée d'archive '{entry}' introuvable."),
        Lang::Es => format!("Error: entrada '{entry}' no encontrada en el archivo comprimido."),
        Lang::PtBr => format!("Erro: entrada '{entry}' não encontrada no arquivo compactado."),
        Lang::ZhCn => format!("错误：未找到归档条目 '{entry}'。"),
        Lang::Ja => format!("エラー：アーカイブエントリ '{entry}' が見つかりません。"),
    }
}

/// Localized labels and descriptive values for `pccryptor-cli info` output (`KB-15A-01`).
pub struct InfoLabels {
    pub file: &'static str,
    pub format: &'static str,
    pub integrity: &'static str,
    pub original_size: &'static str,
    pub file_size: &'static str,
    pub expected_size: &'static str,
    pub structure: &'static str,
    pub ciphertext: &'static str,
    pub recipients: &'static str,
    pub content_type: &'static str,
    pub recipient_hint: &'static str,
    pub x25519_keys: &'static str,
    pub scrypt: &'static str,
    pub valid: &'static str,
    pub mismatch: &'static str,
    pub armored: &'static str,
    pub binary: &'static str,
    pub scrypt_no: &'static str,
    pub scrypt_yes: &'static str,
    pub bool_true: &'static str,
    pub bool_false: &'static str,
    pub tfs1_legacy: &'static str,
    pub hmac_etm: &'static str,
    pub no_mac_legacy: &'static str,
    pub sos_tfs1_fmt: &'static str,
    pub ssp1_v2_mode: &'static str,
    pub ssp1_v1_mode: &'static str,
    pub ssp1_integrity: &'static str,
    pub age_integrity: &'static str,
}

const INFO_EN: InfoLabels = InfoLabels {
    file: "File:          ",
    format: "Format:        ",
    integrity: "Integrity:     ",
    original_size: "Original size: ",
    file_size: "File size:     ",
    expected_size: "Expected size: ",
    structure: "Structure:     ",
    ciphertext: "Ciphertext:    ",
    recipients: "Recipients:    ",
    content_type: "Content type:  ",
    recipient_hint: "RecipientHint: ",
    x25519_keys: "X25519 keys:   ",
    scrypt: "scrypt:        ",
    valid: "VALID",
    mismatch: "MISMATCH (truncated or trailing bytes)",
    armored: "ASCII armored",
    binary: "binary",
    scrypt_no: "no",
    scrypt_yes: "yes",
    bool_true: "true",
    bool_false: "false",
    tfs1_legacy: "TFS1 (legacy)",
    hmac_etm: "HMAC-SHA256 (Encrypt-then-MAC)",
    no_mac_legacy: "None (unauthenticated legacy TFS1)",
    sos_tfs1_fmt: "SendOtherSocials TFS1 (legacy 36B header + ZIP)",
    ssp1_v2_mode: "SSP1 v2 (NF-20 multi-recipient)",
    ssp1_v1_mode: "SSP1 v1 (single-recipient)",
    ssp1_integrity: "ML-KEM + AES-256-GCM AEAD (64 KiB streaming)",
    age_integrity: "HMAC-SHA256 header MAC + ChaCha20-Poly1305 STREAM",
};

const INFO_RU: InfoLabels = InfoLabels {
    file: "Файл:             ",
    format: "Формат:           ",
    integrity: "Целостность:      ",
    original_size: "Исходный размер:  ",
    file_size: "Размер файла:     ",
    expected_size: "Ожидаемый размер: ",
    structure: "Структура:        ",
    ciphertext: "Шифротекст:       ",
    recipients: "Получатели:       ",
    content_type: "Тип содержимого:  ",
    recipient_hint: "Подсказка получ.: ",
    x25519_keys: "Ключи X25519:     ",
    scrypt: "scrypt:           ",
    valid: "КОРРЕКТНА",
    mismatch: "НЕСОВПАДЕНИЕ (файл усечён или содержит лишние байты)",
    armored: "ASCII Armor",
    binary: "бинарный",
    scrypt_no: "нет",
    scrypt_yes: "да",
    bool_true: "да",
    bool_false: "нет",
    tfs1_legacy: "TFS1 (устаревший)",
    hmac_etm: "HMAC-SHA256 (Encrypt-then-MAC)",
    no_mac_legacy: "Нет (неаутентифицированный устаревший TFS1)",
    sos_tfs1_fmt: "SendOtherSocials TFS1 (устаревший заголовок 36 Б + ZIP)",
    ssp1_v2_mode: "SSP1 v2 (NF-20, несколько получателей)",
    ssp1_v1_mode: "SSP1 v1 (один получатель)",
    ssp1_integrity: "ML-KEM + AES-256-GCM AEAD (потоково по 64 КиБ)",
    age_integrity: "HMAC-SHA256 MAC заголовка + ChaCha20-Poly1305 STREAM",
};

const INFO_DE: InfoLabels = InfoLabels {
    file: "Datei:         ",
    format: "Format:        ",
    integrity: "Integrität:    ",
    original_size: "Originalgröße: ",
    file_size: "Dateigröße:    ",
    expected_size: "Erwartet:      ",
    structure: "Struktur:      ",
    ciphertext: "Chiffretext:   ",
    recipients: "Empfänger:     ",
    content_type: "Inhaltstyp:    ",
    recipient_hint: "Hinweis:       ",
    x25519_keys: "X25519-Schl.:  ",
    scrypt: "scrypt:        ",
    valid: "GÜLTIG",
    mismatch: "ABWEICHUNG (abgeschnitten oder überzählige Bytes)",
    armored: "ASCII-Armor",
    binary: "binär",
    scrypt_no: "nein",
    scrypt_yes: "ja",
    bool_true: "ja",
    bool_false: "nein",
    tfs1_legacy: "TFS1 (veraltet)",
    hmac_etm: "HMAC-SHA256 (Encrypt-then-MAC)",
    no_mac_legacy: "Keine (unauthentifiziertes veraltetes TFS1)",
    sos_tfs1_fmt: "SendOtherSocials TFS1 (veralteter 36-B-Header + ZIP)",
    ssp1_v2_mode: "SSP1 v2 (NF-20, mehrere Empfänger)",
    ssp1_v1_mode: "SSP1 v1 (ein Empfänger)",
    ssp1_integrity: "ML-KEM + AES-256-GCM AEAD (64-KiB-Streaming)",
    age_integrity: "HMAC-SHA256-Header-MAC + ChaCha20-Poly1305 STREAM",
};

const INFO_FR: InfoLabels = InfoLabels {
    file: "Fichier :          ",
    format: "Format :           ",
    integrity: "Intégrité :        ",
    original_size: "Taille d'origine : ",
    file_size: "Taille fichier :   ",
    expected_size: "Taille attendue :  ",
    structure: "Structure :        ",
    ciphertext: "Chiffré :          ",
    recipients: "Destinataires :    ",
    content_type: "Type contenu :     ",
    recipient_hint: "Indice destin. :   ",
    x25519_keys: "Clés X25519 :      ",
    scrypt: "scrypt :           ",
    valid: "VALIDE",
    mismatch: "NON CONFORME (fichier tronqué ou octets excédentaires)",
    armored: "ASCII Armor",
    binary: "binaire",
    scrypt_no: "non",
    scrypt_yes: "oui",
    bool_true: "oui",
    bool_false: "non",
    tfs1_legacy: "TFS1 (hérité)",
    hmac_etm: "HMAC-SHA256 (Encrypt-then-MAC)",
    no_mac_legacy: "Aucune (TFS1 hérité non authentifié)",
    sos_tfs1_fmt: "SendOtherSocials TFS1 (en-tête 36 o hérité + ZIP)",
    ssp1_v2_mode: "SSP1 v2 (NF-20, multi-destinataires)",
    ssp1_v1_mode: "SSP1 v1 (destinataire unique)",
    ssp1_integrity: "ML-KEM + AES-256-GCM AEAD (flux 64 Kio)",
    age_integrity: "MAC d'en-tête HMAC-SHA256 + ChaCha20-Poly1305 STREAM",
};

const INFO_ES: InfoLabels = InfoLabels {
    file: "Archivo:        ",
    format: "Formato:        ",
    integrity: "Integridad:     ",
    original_size: "Tamaño orig.:   ",
    file_size: "Tamaño archivo: ",
    expected_size: "Tamaño esper.:  ",
    structure: "Estructura:     ",
    ciphertext: "Texto cifrado:  ",
    recipients: "Destinatarios:  ",
    content_type: "Tipo contenido: ",
    recipient_hint: "Pista dest.:    ",
    x25519_keys: "Claves X25519:  ",
    scrypt: "scrypt:         ",
    valid: "VÁLIDA",
    mismatch: "DISCREPANCIA (archivo truncado o bytes sobrantes)",
    armored: "ASCII Armor",
    binary: "binario",
    scrypt_no: "no",
    scrypt_yes: "sí",
    bool_true: "sí",
    bool_false: "no",
    tfs1_legacy: "TFS1 (heredado)",
    hmac_etm: "HMAC-SHA256 (Encrypt-then-MAC)",
    no_mac_legacy: "Ninguna (TFS1 heredado sin autenticar)",
    sos_tfs1_fmt: "SendOtherSocials TFS1 (cabecera 36 B heredada + ZIP)",
    ssp1_v2_mode: "SSP1 v2 (NF-20, múltiples destinatarios)",
    ssp1_v1_mode: "SSP1 v1 (un destinatario)",
    ssp1_integrity: "ML-KEM + AES-256-GCM AEAD (flujo de 64 KiB)",
    age_integrity: "MAC de cabecera HMAC-SHA256 + ChaCha20-Poly1305 STREAM",
};

const INFO_PT_BR: InfoLabels = InfoLabels {
    file: "Arquivo:       ",
    format: "Formato:       ",
    integrity: "Integridade:   ",
    original_size: "Tamanho orig.: ",
    file_size: "Tamanho arq.:  ",
    expected_size: "Esperado:      ",
    structure: "Estrutura:     ",
    ciphertext: "Texto cifrado: ",
    recipients: "Destinatários: ",
    content_type: "Tipo conteúdo: ",
    recipient_hint: "Dica dest.:    ",
    x25519_keys: "Chaves X25519: ",
    scrypt: "scrypt:        ",
    valid: "VÁLIDA",
    mismatch: "DIVERGENTE (arquivo truncado ou bytes extras)",
    armored: "ASCII Armor",
    binary: "binário",
    scrypt_no: "não",
    scrypt_yes: "sim",
    bool_true: "sim",
    bool_false: "não",
    tfs1_legacy: "TFS1 (legado)",
    hmac_etm: "HMAC-SHA256 (Encrypt-then-MAC)",
    no_mac_legacy: "Nenhuma (TFS1 legado não autenticado)",
    sos_tfs1_fmt: "SendOtherSocials TFS1 (cabeçalho 36 B legado + ZIP)",
    ssp1_v2_mode: "SSP1 v2 (NF-20, múltiplos destinatários)",
    ssp1_v1_mode: "SSP1 v1 (destinatário único)",
    ssp1_integrity: "ML-KEM + AES-256-GCM AEAD (fluxo de 64 KiB)",
    age_integrity: "MAC de cabeçalho HMAC-SHA256 + ChaCha20-Poly1305 STREAM",
};

const INFO_ZH_CN: InfoLabels = InfoLabels {
    file: "文件：",
    format: "格式：",
    integrity: "完整性：",
    original_size: "原始大小：",
    file_size: "文件大小：",
    expected_size: "预期大小：",
    structure: "结构：",
    ciphertext: "密文：",
    recipients: "接收方：",
    content_type: "内容类型：",
    recipient_hint: "接收方提示：",
    x25519_keys: "X25519 密钥：",
    scrypt: "scrypt：",
    valid: "有效",
    mismatch: "不匹配（文件被截断或存在多余字节）",
    armored: "ASCII Armor",
    binary: "二进制",
    scrypt_no: "否",
    scrypt_yes: "是",
    bool_true: "是",
    bool_false: "否",
    tfs1_legacy: "TFS1（旧版）",
    hmac_etm: "HMAC-SHA256（先加密后认证）",
    no_mac_legacy: "无（未认证的旧版 TFS1）",
    sos_tfs1_fmt: "SendOtherSocials TFS1（旧版 36 字节头 + ZIP）",
    ssp1_v2_mode: "SSP1 v2（NF-20 多接收方）",
    ssp1_v1_mode: "SSP1 v1（单接收方）",
    ssp1_integrity: "ML-KEM + AES-256-GCM AEAD（64 KiB 流式）",
    age_integrity: "HMAC-SHA256 文件头 MAC + ChaCha20-Poly1305 STREAM",
};

const INFO_JA: InfoLabels = InfoLabels {
    file: "ファイル：",
    format: "形式：",
    integrity: "整合性：",
    original_size: "元のサイズ：",
    file_size: "ファイルサイズ：",
    expected_size: "期待サイズ：",
    structure: "構造：",
    ciphertext: "暗号文：",
    recipients: "受信者：",
    content_type: "コンテンツ種別：",
    recipient_hint: "受信者ヒント：",
    x25519_keys: "X25519 鍵：",
    scrypt: "scrypt：",
    valid: "有効",
    mismatch: "不一致（途切れまたは余剰バイトあり）",
    armored: "ASCII Armor",
    binary: "バイナリ",
    scrypt_no: "なし",
    scrypt_yes: "あり",
    bool_true: "あり",
    bool_false: "なし",
    tfs1_legacy: "TFS1（レガシー）",
    hmac_etm: "HMAC-SHA256（暗号化後 MAC 認証）",
    no_mac_legacy: "なし（未認証レガシー TFS1）",
    sos_tfs1_fmt: "SendOtherSocials TFS1（レガシー 36B ヘッダー + ZIP）",
    ssp1_v2_mode: "SSP1 v2（NF-20 複数受信者）",
    ssp1_v1_mode: "SSP1 v1（単一受信者）",
    ssp1_integrity: "ML-KEM + AES-256-GCM AEAD（64 KiB ストリーミング）",
    age_integrity: "HMAC-SHA256 ヘッダー MAC + ChaCha20-Poly1305 STREAM",
};

/// Returns localized `info` field labels (preserving exact English column layout for `Lang::En`).
#[must_use]
pub const fn info_labels(lang: Lang) -> InfoLabels {
    match lang {
        Lang::En => INFO_EN,
        Lang::Ru => INFO_RU,
        Lang::De => INFO_DE,
        Lang::Fr => INFO_FR,
        Lang::Es => INFO_ES,
        Lang::PtBr => INFO_PT_BR,
        Lang::ZhCn => INFO_ZH_CN,
        Lang::Ja => INFO_JA,
    }
}

/// Parameters for [`format_transfer_summary_line`].
pub struct TransferSummaryFmt<'a> {
    pub is_encrypt: bool,
    pub files: u64,
    pub total_bytes: u64,
    pub elapsed_ms: u64,
    pub rate: &'a str,
    pub tfs2: u64,
    pub tfs1: u64,
    pub skipped_symlinks: u64,
}

/// Localized CLI transfer summary line (`encrypt` / `decrypt`).
#[must_use]
pub fn format_transfer_summary_line(s: &TransferSummaryFmt<'_>, lang: Lang) -> String {
    let TransferSummaryFmt {
        is_encrypt,
        files,
        total_bytes,
        elapsed_ms,
        rate,
        tfs2,
        tfs1,
        skipped_symlinks,
    } = *s;
    let bu = plural_bytes_u64(total_bytes, lang);
    match lang {
        Lang::En => {
            let verb = if is_encrypt { "Encrypted" } else { "Decrypted" };
            let unit = if files == 1 { "file" } else { "files" };
            format!(
                "{verb} {files} {unit} ({total_bytes} {bu}) in {elapsed_ms} ms ({rate}) [TFS2: {tfs2}, TFS1: {tfs1}, skipped symlinks: {skipped_symlinks}]"
            )
        }
        Lang::Ru => {
            let verb = if is_encrypt {
                "Зашифровано"
            } else {
                "Расшифровано"
            };
            format!(
                "{verb}: файлов {files} ({total_bytes} Б) за {elapsed_ms} мс ({rate}) [TFS2: {tfs2}, TFS1: {tfs1}, пропущено ссылок: {skipped_symlinks}]"
            )
        }
        Lang::De => {
            let verb = if is_encrypt {
                "Verschlüsselt"
            } else {
                "Entschlüsselt"
            };
            let unit = if files == 1 { "Datei" } else { "Dateien" };
            format!(
                "{verb}: {files} {unit} ({total_bytes} {bu}) in {elapsed_ms} ms ({rate}) [TFS2: {tfs2}, TFS1: {tfs1}, übersprungene Links: {skipped_symlinks}]"
            )
        }
        Lang::Fr => {
            let verb = if is_encrypt {
                "Chiffré"
            } else {
                "Déchiffré"
            };
            let unit = if files <= 1 { "fichier" } else { "fichiers" };
            format!(
                "{verb} : {files} {unit} ({total_bytes} {bu}) en {elapsed_ms} ms ({rate}) [TFS2 : {tfs2}, TFS1 : {tfs1}, liens ignorés : {skipped_symlinks}]"
            )
        }
        Lang::Es => {
            let verb = if is_encrypt { "Cifrado" } else { "Descifrado" };
            let unit = if files == 1 { "archivo" } else { "archivos" };
            format!(
                "{verb}: {files} {unit} ({total_bytes} {bu}) en {elapsed_ms} ms ({rate}) [TFS2: {tfs2}, TFS1: {tfs1}, enlaces omitidos: {skipped_symlinks}]"
            )
        }
        Lang::PtBr => {
            let verb = if is_encrypt {
                "Criptografado"
            } else {
                "Descriptografado"
            };
            let unit = if files == 1 { "arquivo" } else { "arquivos" };
            format!(
                "{verb}: {files} {unit} ({total_bytes} {bu}) em {elapsed_ms} ms ({rate}) [TFS2: {tfs2}, TFS1: {tfs1}, links ignorados: {skipped_symlinks}]"
            )
        }
        Lang::ZhCn => {
            let verb = if is_encrypt { "已加密" } else { "已解密" };
            format!(
                "{verb} {files} 个文件（{total_bytes} {bu}），耗时 {elapsed_ms} ms（{rate}）[TFS2: {tfs2}, TFS1: {tfs1}, 跳过符号链接: {skipped_symlinks}]"
            )
        }
        Lang::Ja => {
            let verb = if is_encrypt {
                "暗号化完了"
            } else {
                "復号完了"
            };
            format!(
                "{verb}：{files} ファイル（{total_bytes} {bu}）、{elapsed_ms} ms（{rate}）[TFS2: {tfs2}, TFS1: {tfs1}, スキップしたリンク: {skipped_symlinks}]"
            )
        }
    }
}

/// Verification method tag used in `--shred-source` CLI confirmation lines (`KB-15A-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShredVerifyKind {
    OnDisk,
    Tfs2HmacZipEntry,
    SosTfs1HeaderSha256,
    Ssp1Aead,
    AgeHeaderMacStream,
}

const fn shred_verify_label(kind: ShredVerifyKind, lang: Lang) -> &'static str {
    match kind {
        ShredVerifyKind::OnDisk => pick(
            lang,
            [
                "on-disk",
                "на диске",
                "Datenträger-",
                "sur disque",
                "en disco",
                "em disco",
                "在磁盘密文校验通过后",
                "ディスク上での検証後に",
            ],
        ),
        ShredVerifyKind::Tfs2HmacZipEntry => pick(
            lang,
            [
                "TFS2 HMAC + ZIP entry",
                "TFS2 HMAC и записей ZIP",
                "TFS2-HMAC- und ZIP-Eintrags-",
                "TFS2 HMAC + entrées ZIP",
                "TFS2 HMAC + entradas ZIP",
                "TFS2 HMAC + entradas ZIP",
                "在 TFS2 HMAC 与 ZIP 条目校验通过后",
                "TFS2 HMAC と ZIP エントリの検証後に",
            ],
        ),
        ShredVerifyKind::SosTfs1HeaderSha256 => pick(
            lang,
            [
                "header, exact size, and constant-time on-disk ciphertext SHA-256",
                "заголовка, точного размера и SHA-256 шифротекста на диске",
                "Header-, Größen- und SHA-256-",
                "de l'en-tête, de la taille exacte et du SHA-256 sur disque",
                "de cabecera, tamaño exacto y SHA-256 del texto cifrado en disco",
                "de cabeçalho, tamanho exato e SHA-256 do texto cifrado em disco",
                "在文件头、精确大小与磁盘密文 SHA-256 校验通过后",
                "ヘッダー・サイズ・ディスク上暗号文 SHA-256 の検証後に",
            ],
        ),
        ShredVerifyKind::Ssp1Aead => pick(
            lang,
            [
                "SSP1 AEAD",
                "SSP1 AEAD",
                "SSP1-AEAD-",
                "SSP1 AEAD",
                "SSP1 AEAD",
                "SSP1 AEAD",
                "在 SSP1 AEAD 校验通过后",
                "SSP1 AEAD の検証後に",
            ],
        ),
        ShredVerifyKind::AgeHeaderMacStream => pick(
            lang,
            [
                "age header MAC + STREAM",
                "MAC заголовка age + STREAM",
                "age-Header-MAC- und STREAM-",
                "MAC d'en-tête age + STREAM",
                "MAC de cabecera age + STREAM",
                "MAC de cabeçalho age + STREAM",
                "在 age 文件头 MAC 与 STREAM 校验通过后",
                "age ヘッダー MAC + STREAM の検証後に",
            ],
        ),
    }
}

/// Localized shred confirmation summary line after on-disk verification.
#[must_use]
pub fn format_shredded_summary_line(
    shredded: u64,
    removed_dirs: u64,
    kind: ShredVerifyKind,
    lang: Lang,
) -> String {
    let tag = shred_verify_label(kind, lang);
    match lang {
        Lang::En => {
            let file_unit = if shredded == 1 { "file" } else { "files" };
            let dir_unit = if removed_dirs == 1 { "dir" } else { "dirs" };
            format!(
                "Shredded {shredded} source {file_unit} (removed {removed_dirs} empty source {dir_unit}) after {tag} verification [CSPRNG + zeroes + MFT rename, bypassing Recycle Bin]."
            )
        }
        Lang::Ru => format!(
            "Уничтожено исходников: {shredded} (удалено пустых папок: {removed_dirs}) после проверки {tag} [CSPRNG + нули + переименование MFT, мимо Корзины]."
        ),
        Lang::De => {
            let file_unit = if shredded == 1 {
                "Quelldatei"
            } else {
                "Quelldateien"
            };
            let dir_phrase = if removed_dirs == 1 {
                String::from("1 leerer Quellordner")
            } else {
                format!("{removed_dirs} leere Quellordner")
            };
            format!(
                "{shredded} {file_unit} geschreddert ({dir_phrase} entfernt) nach {tag}Prüfung [CSPRNG + Nullen + MFT-Umbenennung, ohne Papierkorb]."
            )
        }
        Lang::Fr => {
            let file_phrase = if shredded <= 1 {
                format!("{shredded} fichier source détruit")
            } else {
                format!("{shredded} fichiers source détruits")
            };
            let dir_phrase = if removed_dirs <= 1 {
                format!("{removed_dirs} dossier vide supprimé")
            } else {
                format!("{removed_dirs} dossiers vides supprimés")
            };
            format!(
                "{file_phrase} ({dir_phrase}) après vérification {tag} [CSPRNG + zéros + renommage MFT, hors Corbeille]."
            )
        }
        Lang::Es => {
            let file_phrase = if shredded == 1 {
                String::from("Triturado 1 archivo de origen")
            } else {
                format!("Triturados {shredded} archivos de origen")
            };
            let dir_phrase = if removed_dirs == 1 {
                String::from("1 carpeta vacía eliminada")
            } else {
                format!("{removed_dirs} carpetas vacías eliminadas")
            };
            format!(
                "{file_phrase} ({dir_phrase}) tras verificación {tag} [CSPRNG + ceros + renombrado MFT, sin Papelera]."
            )
        }
        Lang::PtBr => {
            let file_phrase = if shredded == 1 {
                String::from("Destruído 1 arquivo de origem")
            } else {
                format!("Destruídos {shredded} arquivos de origem")
            };
            let dir_phrase = if removed_dirs == 1 {
                String::from("1 pasta vazia removida")
            } else {
                format!("{removed_dirs} pastas vazias removidas")
            };
            format!(
                "{file_phrase} ({dir_phrase}) após verificação {tag} [CSPRNG + zeros + renomeação MFT, fora da Lixeira]."
            )
        }
        Lang::ZhCn => format!(
            "{tag}已粉碎 {shredded} 个源文件（移除 {removed_dirs} 个空源目录）[CSPRNG + 覆写零 + MFT 重命名，绕过回收站]。"
        ),
        Lang::Ja => format!(
            "{tag}元ファイル {shredded} 件をシュレッドしました（空フォルダ削除：{removed_dirs} 件）[CSPRNG + ゼロ上書き + MFT リネーム、ごみ箱経由なし]。"
        ),
    }
}

/// Localized single-file shred confirmation summary line for companion (`sos-tfs1` / `pq` / `age`).
#[must_use]
pub fn format_single_shredded_line(kind: ShredVerifyKind, lang: Lang) -> String {
    let tag = shred_verify_label(kind, lang);
    match lang {
        Lang::En => format!(
            "Shredded 1 source file after {tag} verification [CSPRNG + zeroes + MFT rename, bypassing Recycle Bin]."
        ),
        Lang::Ru => format!(
            "Уничтожен 1 исходный файл после проверки {tag} [CSPRNG + нули + переименование MFT, мимо Корзины]."
        ),
        Lang::De => format!(
            "1 Quelldatei geschreddert nach {tag}Prüfung [CSPRNG + Nullen + MFT-Umbenennung, ohne Papierkorb]."
        ),
        Lang::Fr => format!(
            "1 fichier source détruit après vérification {tag} [CSPRNG + zéros + renommage MFT, hors Corbeille]."
        ),
        Lang::Es => format!(
            "Triturado 1 archivo de origen tras verificación {tag} [CSPRNG + ceros + renombrado MFT, sin Papelera]."
        ),
        Lang::PtBr => format!(
            "Destruído 1 arquivo de origem após verificação {tag} [CSPRNG + zeros + renomeação MFT, fora da Lixeira]."
        ),
        Lang::ZhCn => format!(
            "{tag}已粉碎 1 个源文件 [CSPRNG + 覆写零 + MFT 重命名，绕过回收站]。"
        ),
        Lang::Ja => format!(
            "{tag}元ファイル 1 件をシュレッドしました [CSPRNG + ゼロ上書き + MFT リネーム、ごみ箱経由なし]。"
        ),
    }
}

/// Parameters for [`format_verify_summary_line`].
pub struct VerifySummaryFmt<'a> {
    pub files: u64,
    pub total_bytes: u64,
    pub elapsed_ms: u64,
    pub rate: &'a str,
    pub tfs2_ok: u64,
    pub tfs1_unauth: u64,
    pub skipped_symlinks: u64,
}

/// Localized verify summary line.
#[must_use]
pub fn format_verify_summary_line(s: &VerifySummaryFmt<'_>, lang: Lang) -> String {
    let VerifySummaryFmt {
        files,
        total_bytes,
        elapsed_ms,
        rate,
        tfs2_ok,
        tfs1_unauth,
        skipped_symlinks,
    } = *s;
    let bu = plural_bytes_u64(total_bytes, lang);
    match lang {
        Lang::En => {
            let unit = if files == 1 { "file" } else { "files" };
            format!(
                "Verified {files} {unit} ({total_bytes} {bu}) in {elapsed_ms} ms ({rate}) [TFS2 MAC OK: {tfs2_ok}, TFS1 unauthenticated: {tfs1_unauth}, skipped symlinks: {skipped_symlinks}]"
            )
        }
        Lang::Ru => format!(
            "Проверено файлов: {files} ({total_bytes} Б) за {elapsed_ms} мс ({rate}) [TFS2 MAC OK: {tfs2_ok}, TFS1 без MAC: {tfs1_unauth}, пропущено ссылок: {skipped_symlinks}]"
        ),
        Lang::De => {
            let unit = if files == 1 { "Datei" } else { "Dateien" };
            format!(
                "Geprüft: {files} {unit} ({total_bytes} {bu}) in {elapsed_ms} ms ({rate}) [TFS2 MAC OK: {tfs2_ok}, TFS1 unauthentifiziert: {tfs1_unauth}, übersprungene Links: {skipped_symlinks}]"
            )
        }
        Lang::Fr => {
            let unit = if files <= 1 { "fichier" } else { "fichiers" };
            format!(
                "Vérifié : {files} {unit} ({total_bytes} {bu}) en {elapsed_ms} ms ({rate}) [TFS2 MAC OK : {tfs2_ok}, TFS1 non authentifié : {tfs1_unauth}, liens ignorés : {skipped_symlinks}]"
            )
        }
        Lang::Es => {
            let unit = if files == 1 { "archivo" } else { "archivos" };
            format!(
                "Verificado: {files} {unit} ({total_bytes} {bu}) en {elapsed_ms} ms ({rate}) [TFS2 MAC OK: {tfs2_ok}, TFS1 sin autenticar: {tfs1_unauth}, enlaces omitidos: {skipped_symlinks}]"
            )
        }
        Lang::PtBr => {
            let unit = if files == 1 { "arquivo" } else { "arquivos" };
            format!(
                "Verificado: {files} {unit} ({total_bytes} {bu}) em {elapsed_ms} ms ({rate}) [TFS2 MAC OK: {tfs2_ok}, TFS1 não autenticado: {tfs1_unauth}, links ignorados: {skipped_symlinks}]"
            )
        }
        Lang::ZhCn => format!(
            "已校验 {files} 个文件（{total_bytes} {bu}），耗时 {elapsed_ms} ms（{rate}）[TFS2 MAC 正常: {tfs2_ok}, 未认证 TFS1: {tfs1_unauth}, 跳过符号链接: {skipped_symlinks}]"
        ),
        Lang::Ja => format!(
            "検証完了：{files} ファイル（{total_bytes} {bu}）、{elapsed_ms} ms（{rate}）[TFS2 MAC OK: {tfs2_ok}, 未認証 TFS1: {tfs1_unauth}, スキップしたリンク: {skipped_symlinks}]"
        ),
    }
}

/// Localized deep verify summary line (`verify --archives` / `.ssp` / `.age`).
#[must_use]
pub fn format_verify_deep_summary_line(
    summary: &pccryptor_core::VaultAuditSummary,
    lang: Lang,
) -> String {
    let (checked, ok, corrupt, unauth, needs_key, skipped) = (
        summary.total_checked,
        summary.ok_count,
        summary.corrupted_count,
        summary.unauthenticated_count,
        summary.needs_key_count,
        summary.skipped_symlinks,
    );
    match lang {
        Lang::En => {
            let unit = if checked == 1 { "file" } else { "files" };
            format!(
                "Verified {checked} {unit}: OK={ok}, corrupted={corrupt}, unauthenticated={unauth}, needs_key={needs_key}, skipped_symlinks={skipped}"
            )
        }
        Lang::Ru => format!(
            "Проверено файлов ({checked}): OK={ok}, повреждено={corrupt}, без_MAC={unauth}, нужен_ключ={needs_key}, пропущено_ссылок={skipped}"
        ),
        Lang::De => {
            let unit = if checked == 1 { "Datei" } else { "Dateien" };
            format!(
                "Geprüft ({checked} {unit}): OK={ok}, beschädigt={corrupt}, unauthentifiziert={unauth}, schlüssel_fehlt={needs_key}, links_übersprungen={skipped}"
            )
        }
        Lang::Fr => {
            let unit = if checked <= 1 { "fichier" } else { "fichiers" };
            format!(
                "Vérifié ({checked} {unit}) : OK={ok}, corrompus={corrupt}, non_authentifiés={unauth}, clé_requise={needs_key}, liens_ignorés={skipped}"
            )
        }
        Lang::Es => {
            let head = if checked == 1 {
                String::from("Verificado 1 archivo")
            } else {
                format!("Verificados {checked} archivos")
            };
            format!(
                "{head}: OK={ok}, dañados={corrupt}, sin_autenticar={unauth}, falta_clave={needs_key}, enlaces_omitidos={skipped}"
            )
        }
        Lang::PtBr => {
            let head = if checked == 1 {
                String::from("Verificado 1 arquivo")
            } else {
                format!("Verificados {checked} arquivos")
            };
            format!(
                "{head}: OK={ok}, corrompidos={corrupt}, não_autenticados={unauth}, falta_chave={needs_key}, links_ignorados={skipped}"
            )
        }
        Lang::ZhCn => format!(
            "已校验 {checked} 个文件：正常={ok}，损坏={corrupt}，未认证={unauth}，缺少密钥={needs_key}，跳过链接={skipped}"
        ),
        Lang::Ja => format!(
            "検証完了（{checked} ファイル）：正常={ok}、破損={corrupt}、未認証={unauth}、鍵不足={needs_key}、スキップリンク={skipped}"
        ),
    }
}

/// Localized warning when decrypting legacy TFS1 files without MAC.
#[must_use]
pub fn warn_decrypt_legacy_tfs1(count: u64, lang: Lang) -> String {
    match lang {
        Lang::En => {
            let unit = if count == 1 { "file" } else { "files" };
            format!("Warning: {count} {unit} used legacy TFS1 format without MAC authentication.")
        }
        Lang::Ru => {
            let phrase = ru_plural(
                count,
                "файл использовал",
                "файла использовали",
                "файлов использовали",
            );
            format!(
                "Предупреждение: {count} {phrase} устаревший формат TFS1 без MAC-аутентификации."
            )
        }
        Lang::De => {
            if count == 1 {
                String::from(
                    "Warnung: 1 Datei nutzte das veraltete TFS1-Format ohne MAC-Authentifizierung.",
                )
            } else {
                format!(
                    "Warnung: {count} Dateien nutzten das veraltete TFS1-Format ohne MAC-Authentifizierung."
                )
            }
        }
        Lang::Fr => {
            if count <= 1 {
                format!(
                    "Avertissement : {count} fichier utilisait le format TFS1 hérité sans authentification MAC."
                )
            } else {
                format!(
                    "Avertissement : {count} fichiers utilisaient le format TFS1 hérité sans authentification MAC."
                )
            }
        }
        Lang::Es => {
            if count == 1 {
                String::from(
                    "Advertencia: 1 archivo usó el formato TFS1 heredado sin autenticación MAC.",
                )
            } else {
                format!(
                    "Advertencia: {count} archivos usaron el formato TFS1 heredado sin autenticación MAC."
                )
            }
        }
        Lang::PtBr => {
            if count == 1 {
                String::from("Aviso: 1 arquivo usou o formato TFS1 legado sem autenticação MAC.")
            } else {
                format!(
                    "Aviso: {count} arquivos usaram o formato TFS1 legado sem autenticação MAC."
                )
            }
        }
        Lang::ZhCn => format!("警告：{count} 个文件使用了不带 MAC 认证的旧版 TFS1 格式。"),
        Lang::Ja => {
            format!("警告：{count} 件のファイルが MAC 認証のないレガシー TFS1 形式でした。")
        }
    }
}

/// Localized plain archive RAM inspection note.
#[must_use]
pub const fn note_plain_archive_cli(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "Note: Plain unencrypted archive (inspected in RAM, 0 bytes written to disk).",
            "Примечание: открытый незашифрованный архив (просмотр в RAM, 0 байт записано на диск).",
            "Hinweis: Unverschlüsseltes Archiv (Prüfung im RAM, 0 Bytes auf Datenträger geschrieben).",
            "Remarque : archive en clair non chiffrée (inspectée en RAM, 0 octet écrit sur disque).",
            "Nota: archivo comprimido sin cifrar (inspeccionado en RAM, 0 bytes escritos en disco).",
            "Nota: arquivo compactado sem criptografia (inspecionado em RAM, 0 bytes gravados no disco).",
            "提示：普通未加密归档（仅在 RAM 中检查，磁盘写入 0 字节）。",
            "注意：未暗号化の通常アーカイブです（RAM 上で検査、ディスク書き込み 0 バイト）。",
        ],
    )
}

/// Localized archive listing footer.
#[must_use]
pub fn format_list_archive_footer(
    path: &str,
    badge: &str,
    shown: usize,
    total: usize,
    lang: Lang,
) -> String {
    match lang {
        Lang::En => {
            let unit = if shown == 1 { "entry" } else { "entries" };
            format!("Archive: {path} ({badge}, {shown} {unit} shown / {total} total)")
        }
        Lang::Ru => format!("Архив: {path} ({badge}, показано записей: {shown} / всего: {total})"),
        Lang::De => {
            let unit = if shown == 1 { "Eintrag" } else { "Einträge" };
            format!("Archiv: {path} ({badge}, {shown} {unit} angezeigt / {total} gesamt)")
        }
        Lang::Fr => {
            let shown_str = if shown <= 1 {
                format!("{shown} entrée affichée")
            } else {
                format!("{shown} entrées affichées")
            };
            format!("Archive : {path} ({badge}, {shown_str} / {total} au total)")
        }
        Lang::Es => {
            let shown_str = if shown == 1 {
                String::from("1 entrada mostrada")
            } else {
                format!("{shown} entradas mostradas")
            };
            format!("Archivo comprimido: {path} ({badge}, {shown_str} / {total} en total)")
        }
        Lang::PtBr => {
            let shown_str = if shown == 1 {
                String::from("1 entrada exibida")
            } else {
                format!("{shown} entradas exibidas")
            };
            format!("Arquivo compactado: {path} ({badge}, {shown_str} / {total} no total)")
        }
        Lang::ZhCn => format!("归档：{path}（{badge}，已显示 {shown} 条 / 共 {total} 条）"),
        Lang::Ja => format!("アーカイブ：{path}（{badge}、表示 {shown} 件 / 合計 {total} 件）"),
    }
}

/// Localized `extract-entry` success line.
#[must_use]
pub fn format_extracted_line(entry: &str, bytes: u64, dest: &str, lang: Lang) -> String {
    let bu = plural_bytes_u64(bytes, lang);
    match lang {
        Lang::En => format!("Extracted '{entry}' ({bytes} {bu}) -> {dest}"),
        Lang::Ru => format!("Извлечено '{entry}' ({bytes} Б) -> {dest}"),
        Lang::De => format!("Extrahiert '{entry}' ({bytes} {bu}) -> {dest}"),
        Lang::Fr => format!("Extrait '{entry}' ({bytes} {bu}) -> {dest}"),
        Lang::Es | Lang::PtBr => format!("Extraído '{entry}' ({bytes} {bu}) -> {dest}"),
        Lang::ZhCn => format!("已提取 '{entry}'（{bytes} {bu}）-> {dest}"),
        Lang::Ja => format!("'{entry}'（{bytes} {bu}）を展開しました -> {dest}"),
    }
}

/// Localized `pack-zip` success line.
#[must_use]
pub fn format_packed_zip_line(
    entries: usize,
    zip_bytes: u64,
    tfs2_bytes: u64,
    is_zip64: bool,
    dest: &str,
    lang: Lang,
) -> String {
    match lang {
        Lang::En => {
            let unit = if entries == 1 { "entry" } else { "entries" };
            format!(
                "Packed {entries} {unit} ({zip_bytes} B ZIP -> {tfs2_bytes} B TFS2, ZIP64: {is_zip64}) -> {dest}"
            )
        }
        Lang::Ru => format!(
            "Упаковано записей: {entries} ({zip_bytes} Б ZIP -> {tfs2_bytes} Б TFS2, ZIP64: {is_zip64}) -> {dest}"
        ),
        Lang::De => {
            let unit = if entries == 1 { "Eintrag" } else { "Einträge" };
            format!(
                "{entries} {unit} verpackt ({zip_bytes} B ZIP -> {tfs2_bytes} B TFS2, ZIP64: {is_zip64}) -> {dest}"
            )
        }
        Lang::Fr => {
            let packed = if entries <= 1 {
                format!("{entries} entrée empaquetée")
            } else {
                format!("{entries} entrées empaquetées")
            };
            format!(
                "{packed} ({zip_bytes} o ZIP -> {tfs2_bytes} o TFS2, ZIP64 : {is_zip64}) -> {dest}"
            )
        }
        Lang::Es => {
            let packed = if entries == 1 {
                String::from("Empaquetada 1 entrada")
            } else {
                format!("Empaquetadas {entries} entradas")
            };
            format!(
                "{packed} ({zip_bytes} B ZIP -> {tfs2_bytes} B TFS2, ZIP64: {is_zip64}) -> {dest}"
            )
        }
        Lang::PtBr => {
            let packed = if entries == 1 {
                String::from("Empacotada 1 entrada")
            } else {
                format!("Empacotadas {entries} entradas")
            };
            format!(
                "{packed} ({zip_bytes} B ZIP -> {tfs2_bytes} B TFS2, ZIP64: {is_zip64}) -> {dest}"
            )
        }
        Lang::ZhCn => format!(
            "已打包 {entries} 个条目（{zip_bytes} B ZIP -> {tfs2_bytes} B TFS2，ZIP64: {is_zip64}）-> {dest}"
        ),
        Lang::Ja => format!(
            "{entries} エントリを ZIP に格納しました（{zip_bytes} B ZIP -> {tfs2_bytes} B TFS2、ZIP64: {is_zip64}）-> {dest}"
        ),
    }
}

/// Formats the body of a top-level [`CryptoError`] without leading `Error:` prefix, mapping
/// `std::io::Error` (directly or nested inside `BatchFailed`) through [`localize_io_error_text`]
/// across ALL 8 locales including `Lang::En` (`KB-15A2-01`) so host Windows OS UI strings (e.g.
/// Cyrillic on Russian Windows) never leak into `--lang en` output.
#[must_use]
pub fn format_crypto_error_body(err: &CryptoError, lang: Lang) -> String {
    if lang != Lang::En {
        return format_crypto_error(err, lang);
    }
    match err {
        CryptoError::Io(io_err) => {
            format!(
                "I/O error: {}",
                localize_io_error_text(&io_err.to_string(), Lang::En)
            )
        }
        CryptoError::BatchFailed { file, source } => {
            format!(
                "failed processing '{file}': {}",
                format_crypto_error_body(source, Lang::En)
            )
        }
        CryptoError::ZipArchiveError(msg) => {
            if msg.to_ascii_lowercase().contains("(os error ") || !msg.is_ascii() {
                format!(
                    "ZIP archive error: {}",
                    localize_zip_archive_error_text(msg, Lang::En)
                )
            } else {
                err.to_string()
            }
        }
        CryptoError::RngFailure(msg) | CryptoError::ThreadPoolError(msg)
            if msg.to_ascii_lowercase().contains("(os error ") || !msg.is_ascii() =>
        {
            format_crypto_error(err, Lang::En)
        }
        CryptoError::InvalidFormat { reason, .. }
            if reason.to_ascii_lowercase().contains("(os error ") || !reason.is_ascii() =>
        {
            format_crypto_error(err, Lang::En)
        }
        _ => err.to_string(),
    }
}

/// Localized top-level `CryptoError` rendering for CLI `stderr` (preserves detailed non-I/O
/// English diagnostics while preventing Windows OS-locale I/O leaks in ALL 8 locales,
/// `KB-15A-01` / `KB-15A2-01`).
#[must_use]
pub fn format_cli_crypto_error(err: &CryptoError, lang: Lang) -> String {
    let msg = format_crypto_error_body(err, lang);
    format_err_line(&msg, lang)
}

/// Localized `ArchiveError` rendering for CLI `stderr` (prevents Windows OS-locale I/O leaks
/// across ALL 8 locales including `Lang::En`, `KB-15A2-01`, `CRT15-S3-02`).
#[must_use]
pub fn format_cli_archive_error(err: &ArchiveError, lang: Lang) -> String {
    if lang == Lang::En {
        let msg = match err {
            ArchiveError::Io(raw) => {
                format!("I/O error: {}", localize_io_error_text(raw, Lang::En))
            }
            ArchiveError::Zip(ZipError::Io(raw)) => {
                format!("ZIP I/O error: {}", localize_io_error_text(raw, Lang::En))
            }
            ArchiveError::CorruptedArchive { reason } => {
                if reason.to_ascii_lowercase().contains("(os error ") {
                    format!("I/O error: {}", localize_io_error_text(reason, Lang::En))
                } else if !reason.is_ascii() {
                    format_archive_error(err, Lang::En).to_string()
                } else {
                    err.to_string()
                }
            }
            ArchiveError::Zip(ZipError::BuildFailed(reason)) => {
                if reason.to_ascii_lowercase().contains("(os error ") {
                    format!(
                        "ZIP I/O error: {}",
                        localize_io_error_text(reason, Lang::En)
                    )
                } else if !reason.is_ascii() {
                    format_archive_error(err, Lang::En).to_string()
                } else {
                    err.to_string()
                }
            }
            ArchiveError::Crypto(crypto_err) => format_crypto_error_body(crypto_err, Lang::En),
            _ => {
                let raw = err.to_string();
                if raw.to_ascii_lowercase().contains("(os error ") || !raw.is_ascii() {
                    format_archive_error(err, Lang::En).to_string()
                } else {
                    raw
                }
            }
        };
        format_err_line(&msg, Lang::En)
    } else {
        let msg = format_archive_error(err, lang);
        format_err_line(msg.as_str(), lang)
    }
}

// ---------------------------------------------------------------------------
// Localized `verify --archives` diagnostics (`archive_cli.rs`, `KB-15A-01`)
// ---------------------------------------------------------------------------

#[must_use]
pub fn warn_verify_deep_weak_zipcrypto(count: u64, lang: Lang) -> String {
    match lang {
        Lang::En => {
            let unit = if count == 1 { "archive" } else { "archives" };
            format!(
                "Warning: verified {count} {unit} containing weak legacy PKWARE ZipCrypto entries (--allow-weak-zipcrypto)."
            )
        }
        Lang::Ru => format!(
            "Предупреждение: проверено архивов ({count}) со слабым устаревшим шифрованием PKWARE ZipCrypto (--allow-weak-zipcrypto)."
        ),
        Lang::De => {
            let unit = if count == 1 { "Archiv" } else { "Archive" };
            format!(
                "Warnung: {count} {unit} mit schwachen veralteten PKWARE-ZipCrypto-Einträgen geprüft (--allow-weak-zipcrypto)."
            )
        }
        Lang::Fr => {
            if count <= 1 {
                format!(
                    "Avertissement : {count} archive contenant des entrées PKWARE ZipCrypto faibles vérifiée (--allow-weak-zipcrypto)."
                )
            } else {
                format!(
                    "Avertissement : {count} archives contenant des entrées PKWARE ZipCrypto faibles vérifiées (--allow-weak-zipcrypto)."
                )
            }
        }
        Lang::Es => {
            if count == 1 {
                String::from(
                    "Advertencia: se verificó 1 archivo comprimido con entradas PKWARE ZipCrypto débiles (--allow-weak-zipcrypto).",
                )
            } else {
                format!(
                    "Advertencia: se verificaron {count} archivos comprimidos con entradas PKWARE ZipCrypto débiles (--allow-weak-zipcrypto)."
                )
            }
        }
        Lang::PtBr => {
            if count == 1 {
                String::from(
                    "Aviso: verificado 1 arquivo compactado contendo entradas PKWARE ZipCrypto fracas (--allow-weak-zipcrypto).",
                )
            } else {
                format!(
                    "Aviso: verificados {count} arquivos compactados contendo entradas PKWARE ZipCrypto fracas (--allow-weak-zipcrypto)."
                )
            }
        }
        Lang::ZhCn => format!(
            "警告：已校验 {count} 个包含较弱旧版 PKWARE ZipCrypto 条目的归档（--allow-weak-zipcrypto）。"
        ),
        Lang::Ja => format!(
            "警告：脆弱なレガシー PKWARE ZipCrypto エントリを含む {count} 件のアーカイブを検証しました（--allow-weak-zipcrypto）。"
        ),
    }
}

#[must_use]
pub fn err_verify_deep_no_supported(path: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Error: no supported encrypted containers or archives found at '{path}'."),
        Lang::Ru => format!("Ошибка: по пути '{path}' не найдено поддерживаемых зашифрованных контейнеров или архивов."),
        Lang::De => format!("Fehler: keine unterstützten verschlüsselten Container oder Archive unter '{path}' gefunden."),
        Lang::Fr => format!("Erreur : aucun conteneur chiffré ni aucune archive pris en charge trouvé dans '{path}'."),
        Lang::Es => format!("Error: no se encontraron contenedores cifrados ni archivos comprimidos compatibles en '{path}'."),
        Lang::PtBr => format!("Erro: nenhum contêiner criptografado ou arquivo compactado compatível encontrado em '{path}'."),
        Lang::ZhCn => format!("错误：在 '{path}' 未找到受支持的加密容器或归档。"),
        Lang::Ja => format!("エラー：'{path}' に対応している暗号化コンテナまたはアーカイブが見つかりません。"),
    }
}

#[must_use]
pub fn err_verify_deep_weak_zipcrypto_rejected(count: u64, lang: Lang) -> String {
    match lang {
        Lang::En => {
            let unit = if count == 1 { "archive" } else { "archives" };
            format!(
                "Error: rejected {count} {unit} containing weak legacy PKWARE ZipCrypto entries (pass --allow-weak-zipcrypto to explicitly permit weak ZipCrypto)."
            )
        }
        Lang::Ru => format!(
            "Ошибка: отклонено архивов ({count}) со слабым устаревшим шифрованием PKWARE ZipCrypto (укажите --allow-weak-zipcrypto для явного разрешения)."
        ),
        Lang::De => {
            let unit = if count == 1 { "Archiv" } else { "Archive" };
            format!(
                "Fehler: {count} {unit} mit schwachen PKWARE-ZipCrypto-Einträgen abgelehnt (mit --allow-weak-zipcrypto ausdrücklich erlauben)."
            )
        }
        Lang::Fr => {
            if count <= 1 {
                format!(
                    "Erreur : {count} archive contenant des entrées PKWARE ZipCrypto faibles rejetée (utilisez --allow-weak-zipcrypto pour l'autoriser explicitement)."
                )
            } else {
                format!(
                    "Erreur : {count} archives contenant des entrées PKWARE ZipCrypto faibles rejetées (utilisez --allow-weak-zipcrypto pour l'autoriser explicitement)."
                )
            }
        }
        Lang::Es => {
            if count == 1 {
                String::from(
                    "Error: se rechazó 1 archivo comprimido con entradas PKWARE ZipCrypto débiles (use --allow-weak-zipcrypto para permitirlo explícitamente).",
                )
            } else {
                format!(
                    "Error: se rechazaron {count} archivos comprimidos con entradas PKWARE ZipCrypto débiles (use --allow-weak-zipcrypto para permitirlo explícitamente)."
                )
            }
        }
        Lang::PtBr => {
            if count == 1 {
                String::from(
                    "Erro: recusado 1 arquivo compactado com entradas PKWARE ZipCrypto fracas (use --allow-weak-zipcrypto para permitir explicitamente).",
                )
            } else {
                format!(
                    "Erro: recusados {count} arquivos compactados com entradas PKWARE ZipCrypto fracas (use --allow-weak-zipcrypto para permitir explicitamente)."
                )
            }
        }
        Lang::ZhCn => format!(
            "错误：已拒绝 {count} 个包含较弱旧版 PKWARE ZipCrypto 条目的归档（请传入 --allow-weak-zipcrypto 以明确允许）。"
        ),
        Lang::Ja => format!(
            "エラー：脆弱なレガシー PKWARE ZipCrypto エントリを含む {count} 件のアーカイブを拒否しました（明示的に許可するには --allow-weak-zipcrypto を指定してください）。"
        ),
    }
}

#[must_use]
pub fn err_verify_deep_failed(corrupted: u64, needs_key: u64, lang: Lang) -> String {
    match lang {
        Lang::En => format!(
            "Error: integrity verification failed ({corrupted} corrupted, {needs_key} missing key)."
        ),
        Lang::Ru => format!(
            "Ошибка: проверка целостности не пройдена (повреждено: {corrupted}, отсутствует ключ: {needs_key})."
        ),
        Lang::De => format!(
            "Fehler: Integritätsprüfung fehlgeschlagen ({corrupted} beschädigt, {needs_key} ohne Schlüssel)."
        ),
        Lang::Fr => {
            let c_lbl = if corrupted <= 1 {
                "corrompu"
            } else {
                "corrompus"
            };
            let k_lbl = if needs_key <= 1 {
                "clé manquante"
            } else {
                "clés manquantes"
            };
            format!(
                "Erreur : échec de la vérification d'intégrité ({corrupted} {c_lbl}, {needs_key} {k_lbl})."
            )
        }
        Lang::Es => {
            let c_lbl = if corrupted == 1 {
                "dañado"
            } else {
                "dañados"
            };
            format!(
                "Error: falló la verificación de integridad ({corrupted} {c_lbl}, {needs_key} sin clave)."
            )
        }
        Lang::PtBr => {
            let c_lbl = if corrupted == 1 {
                "corrompido"
            } else {
                "corrompidos"
            };
            format!(
                "Erro: falha na verificação de integridade ({corrupted} {c_lbl}, {needs_key} sem chave)."
            )
        }
        Lang::ZhCn => format!(
            "错误：完整性校验失败（损坏 {corrupted} 个，缺少密钥 {needs_key} 个）。"
        ),
        Lang::Ja => format!(
            "エラー：整合性検証に失敗しました（破損 {corrupted} 件、鍵不足 {needs_key} 件）。"
        ),
    }
}

#[must_use]
pub fn err_verify_deep_legacy_tfs1_rejected(count: u64, lang: Lang) -> String {
    match lang {
        Lang::En => {
            let unit = if count == 1 { "file" } else { "files" };
            format!(
                "Error: rejected {count} unauthenticated legacy TFS1 {unit} (pass --allow-legacy-tfs1 to explicitly permit legacy TFS1)."
            )
        }
        Lang::Ru => format!(
            "Ошибка: отклонено неаутентифицированных устаревших файлов TFS1: {count} (укажите --allow-legacy-tfs1 для явного разрешения)."
        ),
        Lang::De => {
            let unit = if count == 1 {
                "TFS1-Datei"
            } else {
                "TFS1-Dateien"
            };
            format!(
                "Fehler: {count} unauthentifizierte veraltete {unit} abgelehnt (mit --allow-legacy-tfs1 ausdrücklich erlauben)."
            )
        }
        Lang::Fr => {
            if count <= 1 {
                format!(
                    "Erreur : {count} fichier TFS1 hérité non authentifié rejeté (utilisez --allow-legacy-tfs1 pour l'autoriser explicitement)."
                )
            } else {
                format!(
                    "Erreur : {count} fichiers TFS1 hérités non authentifiés rejetés (utilisez --allow-legacy-tfs1 pour l'autoriser explicitement)."
                )
            }
        }
        Lang::Es => {
            if count == 1 {
                String::from(
                    "Error: se rechazó 1 archivo TFS1 heredado sin autenticar (use --allow-legacy-tfs1 para permitirlo explícitamente).",
                )
            } else {
                format!(
                    "Error: se rechazaron {count} archivos TFS1 heredados sin autenticar (use --allow-legacy-tfs1 para permitirlo explícitamente)."
                )
            }
        }
        Lang::PtBr => {
            if count == 1 {
                String::from(
                    "Erro: recusado 1 arquivo TFS1 legado não autenticado (use --allow-legacy-tfs1 para permitir explicitamente).",
                )
            } else {
                format!(
                    "Erro: recusados {count} arquivos TFS1 legados não autenticados (use --allow-legacy-tfs1 para permitir explicitamente)."
                )
            }
        }
        Lang::ZhCn => format!(
            "错误：已拒绝 {count} 个未认证的旧版 TFS1 文件（请传入 --allow-legacy-tfs1 以明确允许）。"
        ),
        Lang::Ja => format!(
            "エラー：未認証のレガシー TFS1 ファイル {count} 件を拒否しました（明示的に許可するには --allow-legacy-tfs1 を指定してください）。"
        ),
    }
}

// ---------------------------------------------------------------------------
// Localized companion outputs (`companion.rs`, `KB-15A-01`)
// ---------------------------------------------------------------------------

#[must_use]
pub fn format_sos_tfs1_encrypted(bytes: u64, lang: Lang) -> String {
    let bu = plural_bytes_u64(bytes, lang);
    match lang {
        Lang::En => {
            format!("Encrypted 1 file into SendOtherSocials legacy TFS1 container ({bytes} {bu}).")
        }
        Lang::Ru => format!(
            "Зашифрован 1 файл в устаревший контейнер SendOtherSocials TFS1 ({bytes} {bu})."
        ),
        Lang::De => format!(
            "1 Datei im veralteten SendOtherSocials-TFS1-Container verschlüsselt ({bytes} {bu})."
        ),
        Lang::Fr => format!(
            "1 fichier chiffré dans un conteneur SendOtherSocials TFS1 hérité ({bytes} {bu})."
        ),
        Lang::Es => format!(
            "1 archivo cifrado en un contenedor SendOtherSocials TFS1 heredado ({bytes} {bu})."
        ),
        Lang::PtBr => format!(
            "1 arquivo criptografado em um contêiner SendOtherSocials TFS1 legado ({bytes} {bu})."
        ),
        Lang::ZhCn => {
            format!("已将 1 个文件加密为 SendOtherSocials 旧版 TFS1 容器（{bytes} {bu}）。")
        }
        Lang::Ja => format!(
            "1 ファイルを SendOtherSocials レガシー TFS1 コンテナに暗号化しました（{bytes} {bu}）。"
        ),
    }
}

#[must_use]
pub fn format_sos_tfs1_decrypted_zip(bytes: u64, lang: Lang) -> String {
    let bu = plural_bytes_u64(bytes, lang);
    match lang {
        Lang::En => {
            format!("Decrypted SendOtherSocials legacy TFS1 archive to ZIP ({bytes} {bu}).")
        }
        Lang::Ru => {
            format!("Расшифрован устаревший архив SendOtherSocials TFS1 в ZIP ({bytes} {bu}).")
        }
        Lang::De => format!(
            "Veraltetes SendOtherSocials-TFS1-Archiv als ZIP entschlüsselt ({bytes} {bu})."
        ),
        Lang::Fr => {
            format!("Archive SendOtherSocials TFS1 héritée déchiffrée en ZIP ({bytes} {bu}).")
        }
        Lang::Es => {
            format!("Archivo comprimido SendOtherSocials TFS1 heredado descifrado a ZIP ({bytes} {bu}).")
        }
        Lang::PtBr => format!(
            "Arquivo compactado SendOtherSocials TFS1 legado descriptografado para ZIP ({bytes} {bu})."
        ),
        Lang::ZhCn => format!("已将 SendOtherSocials 旧版 TFS1 归档解密为 ZIP（{bytes} {bu}）。"),
        Lang::Ja => format!(
            "SendOtherSocials レガシー TFS1 アーカイブを ZIP に復号しました（{bytes} {bu}）。"
        ),
    }
}

#[must_use]
pub fn format_sos_tfs1_extracted(files: usize, bytes: u64, lang: Lang) -> String {
    let bu = plural_bytes_u64(bytes, lang);
    match lang {
        Lang::En => {
            let unit = if files == 1 { "file" } else { "files" };
            format!(
                "Extracted {files} {unit} ({bytes} {bu}) from SendOtherSocials legacy TFS1 archive."
            )
        }
        Lang::Ru => format!(
            "Извлечено файлов: {files} ({bytes} {bu}) из устаревшего архива SendOtherSocials TFS1."
        ),
        Lang::De => {
            let unit = if files == 1 { "Datei" } else { "Dateien" };
            format!(
                "{files} {unit} ({bytes} {bu}) aus dem veralteten SendOtherSocials-TFS1-Archiv extrahiert."
            )
        }
        Lang::Fr => {
            if files <= 1 {
                format!(
                    "{files} fichier ({bytes} {bu}) extrait de l'archive SendOtherSocials TFS1 héritée."
                )
            } else {
                format!(
                    "{files} fichiers ({bytes} {bu}) extraits de l'archive SendOtherSocials TFS1 héritée."
                )
            }
        }
        Lang::Es => {
            if files == 1 {
                format!(
                    "Extraído 1 archivo ({bytes} {bu}) del archivo comprimido SendOtherSocials TFS1 heredado."
                )
            } else {
                format!(
                    "Extraídos {files} archivos ({bytes} {bu}) del archivo comprimido SendOtherSocials TFS1 heredado."
                )
            }
        }
        Lang::PtBr => {
            if files == 1 {
                format!(
                    "Extraído 1 arquivo ({bytes} {bu}) do arquivo compactado SendOtherSocials TFS1 legado."
                )
            } else {
                format!(
                    "Extraídos {files} arquivos ({bytes} {bu}) do arquivo compactado SendOtherSocials TFS1 legado."
                )
            }
        }
        Lang::ZhCn => format!(
            "已从 SendOtherSocials 旧版 TFS1 归档提取 {files} 个文件（{bytes} {bu}）。"
        ),
        Lang::Ja => format!(
            "SendOtherSocials レガシー TFS1 アーカイブから {files} ファイル（{bytes} {bu}）を展開しました。"
        ),
    }
}

#[must_use]
pub fn format_age_auto_decrypted(bytes: u64, lang: Lang) -> String {
    let bu = plural_bytes_u64(bytes, lang);
    match lang {
        Lang::En => format!("Decrypted age-encryption.org/v1 file ({bytes} {bu})."),
        Lang::Ru => format!("Расшифрован файл age-encryption.org/v1 ({bytes} {bu})."),
        Lang::De => format!("age-encryption.org/v1-Datei entschlüsselt ({bytes} {bu})."),
        Lang::Fr => format!("Fichier age-encryption.org/v1 déchiffré ({bytes} {bu})."),
        Lang::Es => format!("Archivo age-encryption.org/v1 descifrado ({bytes} {bu})."),
        Lang::PtBr => format!("Arquivo age-encryption.org/v1 descriptografado ({bytes} {bu})."),
        Lang::ZhCn => format!("已解密 age-encryption.org/v1 文件（{bytes} {bu}）。"),
        Lang::Ja => format!("age-encryption.org/v1 ファイルを復号しました（{bytes} {bu}）。"),
    }
}

#[must_use]
pub fn format_pq_keygen_cancelled_sspk(vault: &str, sspk: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!(
            "Cancelled: private-key vault '{vault}' was already updated, but exporting public key '{sspk}' was cancelled (0 temporary files left)."
        ),
        Lang::Ru => format!(
            "Отменено: сейф приватных ключей '{vault}' уже обновлён, но экспорт публичного ключа '{sspk}' был отменён (осталось 0 временных файлов)."
        ),
        Lang::De => format!(
            "Abgebrochen: Der Privatschlüssel-Tresor '{vault}' wurde bereits aktualisiert, aber der Export des öffentlichen Schlüssels '{sspk}' wurde abgebrochen (0 temporäre Dateien)."
        ),
        Lang::Fr => format!(
            "Annulé : le coffre de clés privées '{vault}' a déjà été mis à jour, mais l'export de la clé publique '{sspk}' a été annulé (0 fichier temporaire)."
        ),
        Lang::Es => format!(
            "Cancelado: la bóveda de claves privadas '{vault}' ya fue actualizada, pero se canceló la exportación de la clave pública '{sspk}' (0 archivos temporales)."
        ),
        Lang::PtBr => format!(
            "Cancelado: o cofre de chaves privadas '{vault}' já foi atualizado, mas a exportação da chave pública '{sspk}' foi cancelada (0 arquivos temporários)."
        ),
        Lang::ZhCn => format!(
            "已取消：私钥库 '{vault}' 已更新，但导出公钥 '{sspk}' 已取消（未留临时文件）。"
        ),
        Lang::Ja => format!(
            "キャンセル済み：秘密鍵保管庫 '{vault}' は更新済みですが、公開鍵 '{sspk}' の書き出しはキャンセルされました（一時ファイル 0 件）。"
        ),
    }
}

#[must_use]
pub fn format_pq_keygen_warn_sspk_failed(
    vault: &str,
    sspk: &str,
    err: &std::io::Error,
    lang: Lang,
) -> String {
    let reason = localize_io_error_text(&err.to_string(), lang);
    match lang {
        Lang::En => format!(
            "Warning: private-key vault '{vault}' was updated, but exporting public key '{sspk}' failed: {reason}"
        ),
        Lang::Ru => format!(
            "Предупреждение: сейф приватных ключей '{vault}' обновлён, но экспорт публичного ключа '{sspk}' не удался: {reason}"
        ),
        Lang::De => format!(
            "Warnung: Der Privatschlüssel-Tresor '{vault}' wurde aktualisiert, aber der Export des öffentlichen Schlüssels '{sspk}' schlug fehl: {reason}"
        ),
        Lang::Fr => format!(
            "Avertissement : le coffre de clés privées '{vault}' a été mis à jour, mais l'export de la clé publique '{sspk}' a échoué : {reason}"
        ),
        Lang::Es => format!(
            "Advertencia: la bóveda de claves privadas '{vault}' fue actualizada, pero falló la exportación de la clave pública '{sspk}': {reason}"
        ),
        Lang::PtBr => format!(
            "Aviso: o cofre de chaves privadas '{vault}' foi atualizado, mas a exportação da chave pública '{sspk}' falhou: {reason}"
        ),
        Lang::ZhCn => format!(
            "警告：私钥库 '{vault}' 已更新，但导出公钥 '{sspk}' 失败：{reason}"
        ),
        Lang::Ja => format!(
            "警告：秘密鍵保管庫 '{vault}' は更新されましたが、公開鍵 '{sspk}' の書き出しに失敗しました：{reason}"
        ),
    }
}

#[must_use]
pub fn format_pq_keygen_summary(
    suite: &str,
    vault: &str,
    key_id: &str,
    pub_key: &str,
    fp: &str,
    lang: Lang,
) -> String {
    match lang {
        Lang::En => format!(
            "Generated {suite} keypair in encrypted vault: {vault}\nKey ID:      {key_id}\nPublic key:  {pub_key}\nFingerprint: {fp}"
        ),
        Lang::Ru => format!(
            "Создана ключевая пара {suite} в зашифрованном сейфе: {vault}\nID ключа:    {key_id}\nПубл. ключ:  {pub_key}\nОтпечаток:   {fp}"
        ),
        Lang::De => format!(
            "Schlüsselpaar {suite} im verschlüsselten Tresor erstellt: {vault}\nSchlüssel-ID: {key_id}\nÖff. Schlüss.: {pub_key}\nFingerabdruck: {fp}"
        ),
        Lang::Fr => format!(
            "Paire de clés {suite} générée dans le coffre chiffré : {vault}\nID de clé :   {key_id}\nClé publique : {pub_key}\nEmpreinte :   {fp}"
        ),
        Lang::Es => format!(
            "Par de claves {suite} generado en bóveda cifrada: {vault}\nID de clave:   {key_id}\nClave pública: {pub_key}\nHuella:        {fp}"
        ),
        Lang::PtBr => format!(
            "Par de chaves {suite} gerado no cofre criptografado: {vault}\nID da chave:   {key_id}\nChave pública: {pub_key}\nImpressão dig.: {fp}"
        ),
        Lang::ZhCn => format!(
            "已在加密密钥库中生成 {suite} 密钥对：{vault}\n密钥 ID：{key_id}\n公钥：{pub_key}\n指纹：{fp}"
        ),
        Lang::Ja => format!(
            "暗号化保管庫に {suite} 鍵ペアを生成しました：{vault}\n鍵 ID：{key_id}\n公開鍵：{pub_key}\nフィンガープリント：{fp}"
        ),
    }
}

#[must_use]
pub fn format_pq_encrypted(
    input: &str,
    output: &str,
    is_multi: bool,
    count: usize,
    lang: Lang,
) -> String {
    let mode = if is_multi {
        "SSP1 v2 (NF-20)"
    } else {
        "SSP1 v1"
    };
    match lang {
        Lang::En => {
            let unit = if count == 1 {
                "recipient"
            } else {
                "recipients"
            };
            format!("Encrypted {input} -> {output} ({mode}, {count} {unit}).")
        }
        Lang::Ru => format!("Зашифровано {input} -> {output} ({mode}, получателей: {count})."),
        Lang::De => format!("Verschlüsselt {input} -> {output} ({mode}, {count} Empfänger)."),
        Lang::Fr => {
            let unit = if count <= 1 {
                "destinataire"
            } else {
                "destinataires"
            };
            format!("Chiffré {input} -> {output} ({mode}, {count} {unit}).")
        }
        Lang::Es => {
            let unit = if count == 1 {
                "destinatario"
            } else {
                "destinatarios"
            };
            format!("Cifrado {input} -> {output} ({mode}, {count} {unit}).")
        }
        Lang::PtBr => {
            let unit = if count == 1 {
                "destinatário"
            } else {
                "destinatários"
            };
            format!("Criptografado {input} -> {output} ({mode}, {count} {unit}).")
        }
        Lang::ZhCn => format!("已加密 {input} -> {output}（{mode}，{count} 个接收方）。"),
        Lang::Ja => format!("暗号化完了 {input} -> {output}（{mode}、受信者 {count} 名）。"),
    }
}

#[must_use]
pub fn format_pq_decrypted(
    version: u8,
    suite: &str,
    size: u64,
    filename: &str,
    output: &str,
    lang: Lang,
) -> String {
    let bu = plural_bytes_u64(size, lang);
    match lang {
        Lang::En => format!(
            "Decrypted SSP1 v{version} ({suite}, {size} {bu}, original name '{filename}') -> {output}."
        ),
        Lang::Ru => format!(
            "Расшифрован SSP1 v{version} ({suite}, {size} {bu}, исходное имя '{filename}') -> {output}."
        ),
        Lang::De => format!(
            "SSP1 v{version} entschlüsselt ({suite}, {size} {bu}, Originalname '{filename}') -> {output}."
        ),
        Lang::Fr => format!(
            "SSP1 v{version} déchiffré ({suite}, {size} {bu}, nom d'origine '{filename}') -> {output}."
        ),
        Lang::Es => format!(
            "SSP1 v{version} descifrado ({suite}, {size} {bu}, nombre original '{filename}') -> {output}."
        ),
        Lang::PtBr => format!(
            "SSP1 v{version} descriptografado ({suite}, {size} {bu}, nome original '{filename}') -> {output}."
        ),
        Lang::ZhCn => format!(
            "已解密 SSP1 v{version}（{suite}，{size} {bu}，原始文件名 '{filename}'）-> {output}。"
        ),
        Lang::Ja => format!(
            "SSP1 v{version} を復号しました（{suite}、{size} {bu}、元の名前 '{filename}'）-> {output}。"
        ),
    }
}

#[must_use]
pub fn format_pq_vault_summary(
    vault_path: &str,
    own_len: usize,
    peers_len: usize,
    replay_len: usize,
    lang: Lang,
) -> String {
    match lang {
        Lang::En => format!(
            "Verified .ssbk vault: {vault_path}\nOwn keys:      {own_len}\nPeer contacts: {peers_len}\nReplay cache:  {replay_len}"
        ),
        Lang::Ru => format!(
            "Проверен сейф .ssbk: {vault_path}\nСвои ключи:     {own_len}\nКонтакты:       {peers_len}\nКэш повторов:   {replay_len}"
        ),
        Lang::De => format!(
            "Geprüfter .ssbk-Tresor: {vault_path}\nEigene Schlüssel: {own_len}\nKontakte:         {peers_len}\nReplay-Cache:     {replay_len}"
        ),
        Lang::Fr => format!(
            "Coffre .ssbk vérifié : {vault_path}\nClés personnelles : {own_len}\nContacts :          {peers_len}\nCache anti-rejeu :  {replay_len}"
        ),
        Lang::Es => format!(
            "Bóveda .ssbk verificada: {vault_path}\nClaves propias: {own_len}\nContactos:      {peers_len}\nCaché replay:   {replay_len}"
        ),
        Lang::PtBr => format!(
            "Cofre .ssbk verificado: {vault_path}\nChaves próprias: {own_len}\nContatos:        {peers_len}\nCache replay:    {replay_len}"
        ),
        Lang::ZhCn => format!(
            "已校验 .ssbk 密钥库：{vault_path}\n自有密钥：{own_len}\n联系人：{peers_len}\n防重放缓存：{replay_len}"
        ),
        Lang::Ja => format!(
            ".ssbk 保管庫を検証しました：{vault_path}\n自分の鍵：{own_len}\n連絡先：{peers_len}\nリプレイキャッシュ：{replay_len}"
        ),
    }
}

#[must_use]
pub fn format_pq_backup_exported(bytes: u64, dst_vault: &str, lang: Lang) -> String {
    let bu = plural_bytes_u64(bytes, lang);
    match lang {
        Lang::En => format!("Exported authenticated .ssbk vault ({bytes} {bu}) -> {dst_vault}."),
        Lang::Ru => {
            format!("Экспортирован аутентифицированный сейф .ssbk ({bytes} {bu}) -> {dst_vault}.")
        }
        Lang::De => {
            format!("Authentifizierter .ssbk-Tresor exportiert ({bytes} {bu}) -> {dst_vault}.")
        }
        Lang::Fr => format!("Coffre .ssbk authentifié exporté ({bytes} {bu}) -> {dst_vault}."),
        Lang::Es => format!("Bóveda .ssbk autenticada exportada ({bytes} {bu}) -> {dst_vault}."),
        Lang::PtBr => format!("Cofre .ssbk autenticado exportado ({bytes} {bu}) -> {dst_vault}."),
        Lang::ZhCn => format!("已导出认证 .ssbk 密钥库（{bytes} {bu}）-> {dst_vault}。"),
        Lang::Ja => {
            format!("認証済み .ssbk 保管庫を書き出しました（{bytes} {bu}）-> {dst_vault}。")
        }
    }
}

#[must_use]
pub fn format_age_keygen_saved(pub_str: &str, path: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Public key: {pub_str}\nIdentity saved atomically to: {path}"),
        Lang::Ru => format!("Публичный ключ: {pub_str}\nИдентификатор атомарно сохранён в: {path}"),
        Lang::De => {
            format!("Öffentlicher Schlüssel: {pub_str}\nIdentität atomar gespeichert unter: {path}")
        }
        Lang::Fr => {
            format!("Clé publique : {pub_str}\nIdentité enregistrée atomiquement dans : {path}")
        }
        Lang::Es => format!("Clave pública: {pub_str}\nIdentidad guardada atómicamente en: {path}"),
        Lang::PtBr => format!("Chave pública: {pub_str}\nIdentidade salva atomicamente em: {path}"),
        Lang::ZhCn => format!("公钥：{pub_str}\n身份密钥已原子保存至：{path}"),
        Lang::Ja => format!("公開鍵：{pub_str}\n秘密鍵をアトミックに保存しました：{path}"),
    }
}

#[must_use]
pub fn format_age_encrypted(input: &str, output: &str, bytes: u64, lang: Lang) -> String {
    let bu = plural_bytes_u64(bytes, lang);
    match lang {
        Lang::En => {
            format!("Encrypted {input} -> {output} (age-encryption.org/v1, {bytes} {bu}).")
        }
        Lang::Ru => {
            format!("Зашифровано {input} -> {output} (age-encryption.org/v1, {bytes} {bu}).")
        }
        Lang::De => {
            format!("Verschlüsselt {input} -> {output} (age-encryption.org/v1, {bytes} {bu}).")
        }
        Lang::Fr => format!("Chiffré {input} -> {output} (age-encryption.org/v1, {bytes} {bu})."),
        Lang::Es => format!("Cifrado {input} -> {output} (age-encryption.org/v1, {bytes} {bu})."),
        Lang::PtBr => {
            format!("Criptografado {input} -> {output} (age-encryption.org/v1, {bytes} {bu}).")
        }
        Lang::ZhCn => {
            format!("已加密 {input} -> {output}（age-encryption.org/v1，{bytes} {bu}）。")
        }
        Lang::Ja => {
            format!("暗号化完了 {input} -> {output}（age-encryption.org/v1、{bytes} {bu}）。")
        }
    }
}

#[must_use]
pub fn format_age_decrypted(input: &str, output: &str, bytes: u64, lang: Lang) -> String {
    let bu = plural_bytes_u64(bytes, lang);
    match lang {
        Lang::En => {
            format!("Decrypted {input} -> {output} (age-encryption.org/v1, {bytes} {bu}).")
        }
        Lang::Ru => {
            format!("Расшифровано {input} -> {output} (age-encryption.org/v1, {bytes} {bu}).")
        }
        Lang::De => {
            format!("Entschlüsselt {input} -> {output} (age-encryption.org/v1, {bytes} {bu}).")
        }
        Lang::Fr => {
            format!("Déchiffré {input} -> {output} (age-encryption.org/v1, {bytes} {bu}).")
        }
        Lang::Es => {
            format!("Descifrado {input} -> {output} (age-encryption.org/v1, {bytes} {bu}).")
        }
        Lang::PtBr => {
            format!("Descriptografado {input} -> {output} (age-encryption.org/v1, {bytes} {bu}).")
        }
        Lang::ZhCn => {
            format!("已解密 {input} -> {output}（age-encryption.org/v1，{bytes} {bu}）。")
        }
        Lang::Ja => {
            format!("復号完了 {input} -> {output}（age-encryption.org/v1、{bytes} {bu}）。")
        }
    }
}

// ---------------------------------------------------------------------------
// Localized password acquisition errors (`password.rs`, `KB-15A-01`)
// ---------------------------------------------------------------------------

/// Localized password source label kind for [`crate::password`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PwSourceKind {
    Stdin,
    PasswordFile,
    EnvVar,
    Console,
}

const fn pw_source_label(kind: PwSourceKind, lang: Lang) -> &'static str {
    match kind {
        PwSourceKind::Stdin => pick(
            lang,
            [
                "stdin",
                "stdin",
                "stdin",
                "stdin",
                "stdin",
                "de stdin",
                "标准输入",
                "標準入力",
            ],
        ),
        PwSourceKind::PasswordFile => pick(
            lang,
            [
                "password file",
                "файла пароля",
                "Passwortdatei",
                "le fichier de mot de passe",
                "el archivo de contraseña",
                "do arquivo de senha",
                "密码文件",
                "パスワードファイル",
            ],
        ),
        PwSourceKind::EnvVar => pick(
            lang,
            [
                "environment variable",
                "переменной окружения",
                "Umgebungsvariable",
                "la variable d'environnement",
                "la variable de entorno",
                "da variável de ambiente",
                "环境变量",
                "環境変数",
            ],
        ),
        PwSourceKind::Console => pick(
            lang,
            [
                "console",
                "консоли",
                "Konsole",
                "la console",
                "la consola",
                "do console",
                "控制台",
                "コンソール",
            ],
        ),
    }
}

#[must_use]
pub const fn pw_err_cancelled(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "password entry cancelled",
            "ввод пароля отменён",
            "Passworteingabe abgebrochen",
            "saisie du mot de passe annulée",
            "entrada de contraseña cancelada",
            "entrada de senha cancelada",
            "已取消密码输入",
            "パスワード入力がキャンセルされました",
        ],
    )
}

#[must_use]
pub fn pw_err_file_ancestor_symlink(path: &str, err: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("password file path rejected (symlink/junction ancestor not allowed) '{path}': {err}"),
        Lang::Ru => format!("путь к файлу пароля отклонён (симлинк/junction в родительском пути запрещён) '{path}': {err}"),
        Lang::De => format!("Pfad zur Passwortdatei abgelehnt (Symlink/Junction im übergeordneten Pfad unzulässig) '{path}': {err}"),
        Lang::Fr => format!("chemin du fichier de mot de passe refusé (lien symbolique/jonction parent interdit) '{path}' : {err}"),
        Lang::Es => format!("ruta del archivo de contraseña rechazada (no se permiten enlaces simbólicos/uniones en la ruta) '{path}': {err}"),
        Lang::PtBr => format!("caminho do arquivo de senha recusado (link simbólico/junção ancestral proibido) '{path}': {err}"),
        Lang::ZhCn => format!("密码文件路径被拒绝（父目录不允许符号链接或联接点）'{path}'：{err}"),
        Lang::Ja => format!("パスワードファイルのパスが拒否されました（親パスにシンボリックリンク/ジャンクション不可）'{path}'：{err}"),
    }
}

#[must_use]
pub fn pw_err_file_inspect(path: &str, err: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("failed to inspect password file '{path}': {err}"),
        Lang::Ru => format!("не удалось проверить файл пароля '{path}': {err}"),
        Lang::De => format!("Passwortdatei '{path}' konnte nicht geprüft werden: {err}"),
        Lang::Fr => format!("impossible d'inspecter le fichier de mot de passe '{path}' : {err}"),
        Lang::Es => format!("no se pudo inspeccionar el archivo de contraseña '{path}': {err}"),
        Lang::PtBr => format!("falha ao inspecionar o arquivo de senha '{path}': {err}"),
        Lang::ZhCn => format!("无法检查密码文件 '{path}'：{err}"),
        Lang::Ja => format!("パスワードファイル '{path}' の確認に失敗しました：{err}"),
    }
}

#[must_use]
pub fn pw_err_file_symlink(path: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("password file must not be a symbolic link or reparse point: {path}"),
        Lang::Ru => format!("файл пароля не должен быть символической ссылкой или точкой повторного анализа: {path}"),
        Lang::De => format!("Passwortdatei darf kein symbolischer Link oder Analysepunkt sein: {path}"),
        Lang::Fr => format!("le fichier de mot de passe ne doit pas être un lien symbolique ni un point d'analyse : {path}"),
        Lang::Es => format!("el archivo de contraseña no puede ser un enlace simbólico ni un punto de reanálisis: {path}"),
        Lang::PtBr => format!("o arquivo de senha não pode ser um link simbólico nem um ponto de nova análise: {path}"),
        Lang::ZhCn => format!("密码文件不得为符号链接或重解析点：{path}"),
        Lang::Ja => format!("パスワードファイルはシンボリックリンクまたはリパースポイントであってはなりません：{path}"),
    }
}

#[must_use]
pub fn pw_err_file_not_regular(path: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("password file path is not a regular file: {path}"),
        Lang::Ru => format!("указанный файл пароля не является обычным файлом: {path}"),
        Lang::De => format!("Pfad zur Passwortdatei ist keine reguläre Datei: {path}"),
        Lang::Fr => {
            format!("le chemin du fichier de mot de passe n'est pas un fichier ordinaire : {path}")
        }
        Lang::Es => format!("la ruta del archivo de contraseña no es un archivo regular: {path}"),
        Lang::PtBr => format!("o caminho do arquivo de senha não é um arquivo comum: {path}"),
        Lang::ZhCn => format!("密码文件路径不是常规文件：{path}"),
        Lang::Ja => format!("パスワードファイルのパスは通常ファイルではありません：{path}"),
    }
}

#[must_use]
pub fn pw_err_file_too_large(max_bytes: usize, lang: Lang) -> String {
    let bu = plural_bytes_u64(max_bytes as u64, lang);
    match lang {
        Lang::En => format!("password file exceeds safety limit of {max_bytes} {bu}"),
        Lang::Ru => format!("размер файла пароля превышает безопасный лимит {max_bytes} {bu}"),
        Lang::De => {
            format!("Passwortdatei überschreitet das Sicherheitslimit von {max_bytes} {bu}")
        }
        Lang::Fr => {
            format!("le fichier de mot de passe dépasse la limite de sécurité de {max_bytes} {bu}")
        }
        Lang::Es => {
            format!("el archivo de contraseña supera el límite de seguridad de {max_bytes} {bu}")
        }
        Lang::PtBr => {
            format!("o arquivo de senha excede o limite de segurança de {max_bytes} {bu}")
        }
        Lang::ZhCn => format!("密码文件超过 {max_bytes} {bu}的安全上限"),
        Lang::Ja => format!("パスワードファイルが安全上限（{max_bytes} {bu}）を超えています"),
    }
}

#[must_use]
pub fn pw_err_file_open(path: &str, err: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("failed to open password file '{path}': {err}"),
        Lang::Ru => format!("не удалось открыть файл пароля '{path}': {err}"),
        Lang::De => format!("Passwortdatei '{path}' konnte nicht geöffnet werden: {err}"),
        Lang::Fr => format!("impossible d'ouvrir le fichier de mot de passe '{path}' : {err}"),
        Lang::Es => format!("no se pudo abrir el archivo de contraseña '{path}': {err}"),
        Lang::PtBr => format!("falha ao abrir o arquivo de senha '{path}': {err}"),
        Lang::ZhCn => format!("无法打开密码文件 '{path}'：{err}"),
        Lang::Ja => format!("パスワードファイル '{path}' を開けませんでした：{err}"),
    }
}

#[must_use]
pub fn pw_err_file_inspect_opened(path: &str, err: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("failed to inspect opened password file '{path}': {err}"),
        Lang::Ru => format!("не удалось проверить открытый файл пароля '{path}': {err}"),
        Lang::De => format!("geöffnete Passwortdatei '{path}' konnte nicht geprüft werden: {err}"),
        Lang::Fr => {
            format!("impossible d'inspecter le fichier de mot de passe ouvert '{path}' : {err}")
        }
        Lang::Es => {
            format!("no se pudo inspeccionar el archivo de contraseña abierto '{path}': {err}")
        }
        Lang::PtBr => format!("falha ao inspecionar o arquivo de senha aberto '{path}': {err}"),
        Lang::ZhCn => format!("无法检查已打开的密码文件 '{path}'：{err}"),
        Lang::Ja => format!("開いたパスワードファイル '{path}' の確認に失敗しました：{err}"),
    }
}

#[must_use]
pub const fn pw_err_env_invalid_name(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "invalid environment variable name",
            "недопустимое имя переменной окружения",
            "ungültiger Name der Umgebungsvariable",
            "nom de variable d'environnement invalide",
            "nombre de variable de entorno no válido",
            "nome de variável de ambiente inválido",
            "无效的环境变量名称",
            "環境変数名が無効です",
        ],
    )
}

#[must_use]
pub fn pw_err_env_not_set(var_name: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("environment variable '{var_name}' is not set"),
        Lang::Ru => format!("переменная окружения '{var_name}' не задана"),
        Lang::De => format!("Umgebungsvariable '{var_name}' ist nicht gesetzt"),
        Lang::Fr => format!("la variable d'environnement '{var_name}' n'est pas définie"),
        Lang::Es => format!("la variable de entorno '{var_name}' no está definida"),
        Lang::PtBr => format!("a variável de ambiente '{var_name}' não está definida"),
        Lang::ZhCn => format!("未设置环境变量 '{var_name}'"),
        Lang::Ja => format!("環境変数 '{var_name}' が設定されていません"),
    }
}

#[must_use]
pub fn pw_err_env_read_failed(var_name: &str, err: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("failed reading environment variable '{var_name}': {err}"),
        Lang::Ru => format!("не удалось прочитать переменную окружения '{var_name}': {err}"),
        Lang::De => format!("Fehler beim Lesen der Umgebungsvariable '{var_name}': {err}"),
        Lang::Fr => format!("échec de lecture de la variable d'environnement '{var_name}' : {err}"),
        Lang::Es => format!("error al leer la variable de entorno '{var_name}': {err}"),
        Lang::PtBr => format!("falha ao ler a variável de ambiente '{var_name}': {err}"),
        Lang::ZhCn => format!("读取环境变量 '{var_name}' 失败：{err}"),
        Lang::Ja => format!("環境変数 '{var_name}' の読み込みに失敗しました：{err}"),
    }
}

#[must_use]
pub fn pw_err_env_too_large(var_name: &str, max_bytes: usize, lang: Lang) -> String {
    let bu = plural_bytes_u64(max_bytes as u64, lang);
    match lang {
        Lang::En => format!("password from environment variable '{var_name}' exceeds safety limit of {max_bytes} {bu}"),
        Lang::Ru => format!("пароль из переменной окружения '{var_name}' превышает безопасный лимит {max_bytes} {bu}"),
        Lang::De => format!("Passwort aus Umgebungsvariable '{var_name}' überschreitet das Sicherheitslimit von {max_bytes} {bu}"),
        Lang::Fr => format!("le mot de passe de la variable '{var_name}' dépasse la limite de sécurité de {max_bytes} {bu}"),
        Lang::Es => format!("la contraseña de la variable '{var_name}' supera el límite de seguridad de {max_bytes} {bu}"),
        Lang::PtBr => format!("a senha da variável '{var_name}' excede o limite de segurança de {max_bytes} {bu}"),
        Lang::ZhCn => format!("来自环境变量 '{var_name}' 的密码超过 {max_bytes} {bu}的安全上限"),
        Lang::Ja => format!("環境変数 '{var_name}' のパスワードが安全上限（{max_bytes} {bu}）を超えています"),
    }
}

#[must_use]
pub const fn pw_err_env_len_overflow(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "environment variable length overflow",
            "переполнение длины переменной окружения",
            "Längenüberlauf der Umgebungsvariable",
            "dépassement de longueur de la variable d'environnement",
            "desbordamiento de longitud de variable de entorno",
            "estouro de comprimento da variável de ambiente",
            "环境变量长度溢出",
            "環境変数の長さがオーバーフローしました",
        ],
    )
}

#[must_use]
pub fn pw_err_source_too_large(kind: PwSourceKind, max_bytes: usize, lang: Lang) -> String {
    let src = pw_source_label(kind, lang);
    let bu = plural_bytes_u64(max_bytes as u64, lang);
    match lang {
        Lang::En => format!("password from {src} exceeds safety limit of {max_bytes} {bu}"),
        Lang::Ru => format!("пароль из {src} превышает безопасный лимит {max_bytes} {bu}"),
        Lang::De => {
            format!("Passwort aus {src} überschreitet das Sicherheitslimit von {max_bytes} {bu}")
        }
        Lang::Fr => format!(
            "le mot de passe lu depuis {src} dépasse la limite de sécurité de {max_bytes} {bu}"
        ),
        Lang::Es => {
            format!("la contraseña desde {src} supera el límite de seguridad de {max_bytes} {bu}")
        }
        Lang::PtBr => format!("a senha {src} excede o limite de segurança de {max_bytes} {bu}"),
        Lang::ZhCn => format!("来自{src}的密码超过 {max_bytes} {bu}的安全上限"),
        Lang::Ja => format!("{src}からのパスワードが安全上限（{max_bytes} {bu}）を超えています"),
    }
}

#[must_use]
pub fn pw_err_source_read_failed(kind: PwSourceKind, err: &str, lang: Lang) -> String {
    let src = pw_source_label(kind, lang);
    match lang {
        Lang::En => format!("failed reading password from {src}: {err}"),
        Lang::Ru => format!("не удалось прочитать пароль из {src}: {err}"),
        Lang::De => format!("Fehler beim Lesen des Passworts aus {src}: {err}"),
        Lang::Fr => format!("échec de lecture du mot de passe depuis {src} : {err}"),
        Lang::Es => format!("error al leer la contraseña desde {src}: {err}"),
        Lang::PtBr => format!("falha ao ler a senha {src}: {err}"),
        Lang::ZhCn => format!("从{src}读取密码失败：{err}"),
        Lang::Ja => format!("{src}からのパスワード読み込みに失敗しました：{err}"),
    }
}

#[must_use]
pub fn pw_err_invalid_utf16(kind: PwSourceKind, lang: Lang) -> String {
    let src = pw_source_label(kind, lang);
    match lang {
        Lang::En => format!("password from {src} contained invalid UTF-16 surrogate pair"),
        Lang::Ru => format!("пароль из {src} содержит недопустимую суррогатную пару UTF-16"),
        Lang::De => format!("Passwort aus {src} enthielt ein ungültiges UTF-16-Surrogatpaar"),
        Lang::Fr => format!(
            "le mot de passe lu depuis {src} contient une paire de substitution UTF-16 invalide"
        ),
        Lang::Es => format!("la contraseña desde {src} contenía un par sustituto UTF-16 no válido"),
        Lang::PtBr => format!("a senha {src} continha um par substituto UTF-16 inválido"),
        Lang::ZhCn => format!("来自{src}的密码包含无效的 UTF-16 代理对"),
        Lang::Ja => format!("{src}からのパスワードに無効な UTF-16 サロゲートペアが含まれています"),
    }
}

#[must_use]
pub fn pw_err_invalid_password(err: &CryptoError, lang: Lang) -> String {
    let loc = format_crypto_error_body(err, lang);
    match lang {
        Lang::En => format!("invalid password: {loc}"),
        Lang::Ru => format!("недопустимый пароль: {loc}"),
        Lang::De => format!("ungültiges Passwort: {loc}"),
        Lang::Fr => format!("mot de passe invalide : {loc}"),
        Lang::Es => format!("contraseña no válida: {loc}"),
        Lang::PtBr => format!("senha inválida: {loc}"),
        Lang::ZhCn => format!("密码无效：{loc}"),
        Lang::Ja => format!("無効なパスワード：{loc}"),
    }
}

#[must_use]
pub const fn pw_err_buffer_bounds(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "password buffer bounds error",
            "ошибка границ буфера пароля",
            "Passwortpuffer-Grenzfehler",
            "erreur de limites du tampon de mot de passe",
            "error de límites del búfer de contraseña",
            "erro de limites do buffer de senha",
            "密码缓冲区边界错误",
            "パスワードバッファの範囲エラー",
        ],
    )
}

#[must_use]
pub const fn pw_err_interactive_too_large(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "interactive password exceeds safety length limit",
            "интерактивный пароль превышает безопасный лимит длины",
            "interaktives Passwort überschreitet das Längenlimit",
            "le mot de passe interactif dépasse la limite de longueur de sécurité",
            "la contraseña interactiva supera el límite de longitud de seguridad",
            "a senha interativa excede o limite de comprimento de segurança",
            "交互输入的密码超过安全长度上限",
            "対話入力のパスワードが安全な長さ上限を超えています",
        ],
    )
}

#[must_use]
pub const fn pw_err_no_console_handle(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "no interactive console handle available; use --password-stdin, --password-file, or --password-env",
            "интерактивный дескриптор консоли недоступен; используйте --password-stdin, --password-file или --password-env",
            "kein interaktives Konsolen-Handle verfügbar; nutzen Sie --password-stdin, --password-file oder --password-env",
            "aucune console interactive disponible ; utilisez --password-stdin, --password-file ou --password-env",
            "no hay consola interactiva disponible; use --password-stdin, --password-file o --password-env",
            "nenhum console interativo disponível; use --password-stdin, --password-file ou --password-env",
            "没有可用的交互式控制台句柄；请使用 --password-stdin、--password-file 或 --password-env",
            "対話型コンソールハンドルを利用できません。--password-stdin、--password-file、または --password-env を使用してください",
        ],
    )
}

#[must_use]
pub const fn pw_err_stdin_not_console(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "stdin is not an interactive console; use --password-stdin, --password-file, or --password-env",
            "stdin не является интерактивной консолью; используйте --password-stdin, --password-file или --password-env",
            "stdin ist keine interaktive Konsole; nutzen Sie --password-stdin, --password-file oder --password-env",
            "stdin n'est pas une console interactive ; utilisez --password-stdin, --password-file ou --password-env",
            "stdin no es una consola interactiva; use --password-stdin, --password-file o --password-env",
            "stdin não é um console interativo; use --password-stdin, --password-file ou --password-env",
            "stdin 不是交互式控制台；请使用 --password-stdin、--password-file 或 --password-env",
            "stdin は対話型コンソールではありません。--password-stdin、--password-file、または --password-env を使用してください",
        ],
    )
}

#[must_use]
pub fn pw_err_prompt_display_failed(err: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("failed to display password prompt: {err}"),
        Lang::Ru => format!("не удалось вывести запрос пароля: {err}"),
        Lang::De => format!("Passwortabfrage konnte nicht angezeigt werden: {err}"),
        Lang::Fr => format!("impossible d'afficher l'invite de mot de passe : {err}"),
        Lang::Es => format!("no se pudo mostrar el aviso de contraseña: {err}"),
        Lang::PtBr => format!("falha ao exibir o prompt de senha: {err}"),
        Lang::ZhCn => format!("无法显示密码提示：{err}"),
        Lang::Ja => format!("パスワードプロンプトの表示に失敗しました：{err}"),
    }
}

#[must_use]
pub fn pw_err_echo_disable_failed(err: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("failed to disable console echo: {err}"),
        Lang::Ru => format!("не удалось отключить отображение ввода в консоли: {err}"),
        Lang::De => format!("Konsolenecho konnte nicht deaktiviert werden: {err}"),
        Lang::Fr => format!("impossible de désactiver l'écho de la console : {err}"),
        Lang::Es => format!("no se pudo desactivar el eco de la consola: {err}"),
        Lang::PtBr => format!("falha ao desativar o eco do console: {err}"),
        Lang::ZhCn => format!("无法禁用控制台回显：{err}"),
        Lang::Ja => format!("コンソールのエコー無効化に失敗しました：{err}"),
    }
}

#[cfg(any(not(windows), test))]
#[must_use]
pub const fn pw_err_interactive_windows_only(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "interactive hidden prompt is supported on Windows; use --password-stdin, --password-file, or --password-env",
            "скрытый интерактивный ввод поддерживается на Windows; используйте --password-stdin, --password-file или --password-env",
            "verdeckte interaktive Eingabe wird unter Windows unterstützt; nutzen Sie --password-stdin, --password-file oder --password-env",
            "la saisie interactive masquée est prise en charge sous Windows ; utilisez --password-stdin, --password-file ou --password-env",
            "la entrada interactiva oculta es compatible con Windows; use --password-stdin, --password-file o --password-env",
            "a entrada interativa oculta é suportada no Windows; use --password-stdin, --password-file ou --password-env",
            "交互式隐藏输入仅在 Windows 上受支持；请使用 --password-stdin、--password-file 或 --password-env",
            "対話型の非表示入力は Windows でサポートされています。--password-stdin、--password-file、または --password-env を使用してください",
        ],
    )
}

// ---------------------------------------------------------------------------
// Localized startup, runtime & Ctrl-C security warnings (`main.rs` & `signal.rs`)
// ---------------------------------------------------------------------------

#[must_use]
pub fn warn_missing_startup_mitigations(mask: u32, lang: Lang) -> String {
    match lang {
        Lang::En => format!(
            "Warning: critical Windows startup hardening mitigation(s) could not be applied (missing mask 0x{mask:08X})."
        ),
        Lang::Ru => format!(
            "Предупреждение: критические защитные политики запуска Windows не были применены (отсутствующая маска 0x{mask:08X})."
        ),
        Lang::De => format!(
            "Warnung: kritische Windows-Start-Schutzmaßnahmen konnten nicht angewendet werden (fehlende Maske 0x{mask:08X})."
        ),
        Lang::Fr => format!(
            "Avertissement : des mesures critiques de durcissement au démarrage Windows n'ont pas pu être appliquées (masque manquant 0x{mask:08X})."
        ),
        Lang::Es => format!(
            "Advertencia: no se pudieron aplicar mitigaciones críticas de inicio de Windows (máscara faltante 0x{mask:08X})."
        ),
        Lang::PtBr => format!(
            "Aviso: mitigações críticas de inicialização do Windows não puderam ser aplicadas (máscara ausente 0x{mask:08X})."
        ),
        Lang::ZhCn => format!(
            "警告：未能应用关键的 Windows 启动加固缓解措施（缺失掩码 0x{mask:08X}）。"
        ),
        Lang::Ja => format!(
            "警告：重要な Windows 起動時ハードニング緩和策を適用できませんでした（欠落マスク 0x{mask:08X}）。"
        ),
    }
}

#[must_use]
pub fn warn_process_dacl_failed(os_err: u32, lang: Lang) -> String {
    match lang {
        Lang::En => format!(
            "Warning: hardened Windows process DACL could not be applied (OS error {os_err}); same-user memory-read isolation may be degraded."
        ),
        Lang::Ru => format!(
            "Предупреждение: не удалось применить защищённый DACL процесса Windows (ошибка ОС {os_err}); изоляция чтения памяти тем же пользователем может быть ослаблена."
        ),
        Lang::De => format!(
            "Warnung: gehärtete Windows-Prozess-DACL konnte nicht angewendet werden (OS-Fehler {os_err}); Speicherlese-Isolation desselben Benutzers möglicherweise eingeschränkt."
        ),
        Lang::Fr => format!(
            "Avertissement : la DACL renforcée du processus Windows n'a pas pu être appliquée (erreur OS {os_err}) ; l'isolation de lecture mémoire peut être réduite."
        ),
        Lang::Es => format!(
            "Advertencia: no se pudo aplicar la DACL endurecida del proceso Windows (error SO {os_err}); el aislamiento de lectura de memoria puede verse reducido."
        ),
        Lang::PtBr => format!(
            "Aviso: não foi possível aplicar a DACL reforçada do processo Windows (erro SO {os_err}); o isolamento de leitura de memória pode estar degradado."
        ),
        Lang::ZhCn => format!(
            "警告：未能应用加固的 Windows 进程 DACL（系统错误 {os_err}）；同用户内存读取隔离可能降低。"
        ),
        Lang::Ja => format!(
            "警告：強化 Windows プロセス DACL を適用できませんでした（OS エラー {os_err}）。同一ユーザーによるメモリ読み取り分離が低下する可能性があります。"
        ),
    }
}

#[must_use]
pub fn warn_startup_thread_dacl_failed(failures: usize, os_err: u32, lang: Lang) -> String {
    match lang {
        Lang::En => {
            let unit = if failures == 1 { "failure" } else { "failures" };
            format!(
                "Warning: hardened Windows thread DACL could not be applied on startup ({failures} {unit}, OS error {os_err}); same-user thread-context isolation may be degraded."
            )
        }
        Lang::Ru => format!(
            "Предупреждение: не удалось применить защищённый DACL потоков на старте (сбоев: {failures}, ошибка ОС {os_err}); изоляция контекста потоков может быть ослаблена."
        ),
        Lang::De => format!(
            "Warnung: gehärtete Windows-Thread-DACL konnte beim Start nicht angewendet werden ({failures} Fehler, OS-Fehler {os_err}); Thread-Kontext-Isolation möglicherweise eingeschränkt."
        ),
        Lang::Fr => {
            let unit = if failures <= 1 { "échec" } else { "échecs" };
            format!(
                "Avertissement : la DACL de thread Windows renforcée n'a pas pu être appliquée au démarrage ({failures} {unit}, erreur OS {os_err}) ; l'isolation de contexte de thread peut être réduite."
            )
        }
        Lang::Es => {
            let unit = if failures == 1 { "fallo" } else { "fallos" };
            format!(
                "Advertencia: no se pudo aplicar la DACL de hilos de Windows al iniciar ({failures} {unit}, error SO {os_err}); el aislamiento de contexto de hilos puede verse reducido."
            )
        }
        Lang::PtBr => {
            let unit = if failures == 1 { "falha" } else { "falhas" };
            format!(
                "Aviso: não foi possível aplicar a DACL de threads do Windows na inicialização ({failures} {unit}, erro SO {os_err}); o isolamento de contexto de threads pode estar degradado."
            )
        }
        Lang::ZhCn => format!(
            "警告：启动时未能应用加固的 Windows 线程 DACL（失败 {failures} 次，系统错误 {os_err}）；同用户线程上下文隔离可能降低。"
        ),
        Lang::Ja => format!(
            "警告：起動時に強化 Windows スレッド DACL を適用できませんでした（失敗 {failures} 件、OS エラー {os_err}）。同一ユーザーのスレッドコンテキスト分離が低下する可能性があります。"
        ),
    }
}

#[must_use]
pub fn warn_worker_thread_dacl_failed(failures: usize, os_err: u32, lang: Lang) -> String {
    match lang {
        Lang::En => {
            let unit = if failures == 1 {
                "worker thread"
            } else {
                "worker threads"
            };
            format!(
                "Warning: hardened Windows thread DACL failed on {failures} {unit} (OS error {os_err}); same-user thread-context isolation may be degraded."
            )
        }
        Lang::Ru => {
            let noun = ru_plural(
                failures as u64,
                "рабочем потоке",
                "рабочих потоках",
                "рабочих потоках",
            );
            format!(
                "Предупреждение: защищённый DACL потоков не применился на {failures} {noun} (ошибка ОС {os_err}); изоляция контекста потоков может быть ослаблена."
            )
        }
        Lang::De => {
            let unit = if failures == 1 {
                "Worker-Thread"
            } else {
                "Worker-Threads"
            };
            format!(
                "Warnung: gehärtete Windows-Thread-DACL schlug bei {failures} {unit} fehl (OS-Fehler {os_err}); Thread-Kontext-Isolation möglicherweise eingeschränkt."
            )
        }
        Lang::Fr => {
            let unit = if failures <= 1 {
                "thread de travail"
            } else {
                "threads de travail"
            };
            format!(
                "Avertissement : la DACL de thread Windows renforcée a échoué sur {failures} {unit} (erreur OS {os_err}) ; l'isolation de contexte peut être réduite."
            )
        }
        Lang::Es => {
            let unit = if failures == 1 {
                "hilo de trabajo"
            } else {
                "hilos de trabajo"
            };
            format!(
                "Advertencia: la DACL de hilos de Windows falló en {failures} {unit} (error SO {os_err}); el aislamiento de contexto puede verse reducido."
            )
        }
        Lang::PtBr => {
            let unit = if failures == 1 {
                "thread de trabalho"
            } else {
                "threads de trabalho"
            };
            format!(
                "Aviso: a DACL de threads do Windows falhou em {failures} {unit} (erro SO {os_err}); o isolamento de contexto pode estar degradado."
            )
        }
        Lang::ZhCn => format!(
            "警告：加固的 Windows 线程 DACL 在 {failures} 个工作线程上失败（系统错误 {os_err}）；同用户线程上下文隔离可能降低。"
        ),
        Lang::Ja => format!(
            "警告：強化 Windows スレッド DACL が {failures} 個のワーカースレッドで失敗しました（OS エラー {os_err}）。同一ユーザーのスレッドコンテキスト分離が低下する可能性があります。"
        ),
    }
}

#[must_use]
pub fn warn_virtual_lock_failed(os_err: u32, lang: Lang) -> String {
    match lang {
        Lang::En => format!(
            "Warning: VirtualLock failed for one or more secret buffers (OS error {os_err}); sensitive memory may be pageable."
        ),
        Lang::Ru => format!(
            "Предупреждение: вызов VirtualLock не удался для одного или нескольких секретных буферов (ошибка ОС {os_err}); чувствительная память может выгружаться в файл подкачки."
        ),
        Lang::De => format!(
            "Warnung: VirtualLock ist für mindestens einen geheimen Puffer fehlgeschlagen (OS-Fehler {os_err}); sensible Daten könnten ausgelagert werden."
        ),
        Lang::Fr => format!(
            "Avertissement : VirtualLock a échoué pour un ou plusieurs tampons secrets (erreur OS {os_err}) ; la mémoire sensible peut être paginée."
        ),
        Lang::Es => format!(
            "Advertencia: VirtualLock falló para uno o más búferes secretos (error SO {os_err}); la memoria sensible puede paginarse."
        ),
        Lang::PtBr => format!(
            "Aviso: VirtualLock falhou para um ou mais buffers secretos (erro SO {os_err}); a memória sensível pode ser paginada."
        ),
        Lang::ZhCn => format!(
            "警告：一个或多个机密缓冲区的 VirtualLock 调用失败（系统错误 {os_err}）；敏感内存可能被换出到页面文件。"
        ),
        Lang::Ja => format!(
            "警告：1 つ以上の機密バッファで VirtualLock に失敗しました（OS エラー {os_err}）。機密メモリがページアウトされる可能性があります。"
        ),
    }
}

#[must_use]
pub const fn warn_ctrl_c_handler_failed(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "Warning: failed to install Windows console control handler; abrupt termination may skip cleanup.",
            "Предупреждение: не удалось установить обработчик консоли Windows; резкое завершение может пропустить очистку.",
            "Warnung: Windows-Konsolen-Kontrollhandler konnte nicht installiert werden; abrupter Abbruch könnte die Bereinigung überspringen.",
            "Avertissement : impossible d'installer le gestionnaire de console Windows ; un arrêt brutal pourrait ignorer le nettoyage.",
            "Advertencia: no se pudo instalar el controlador de consola de Windows; una terminación abrupta podría omitir la limpieza.",
            "Aviso: falha ao instalar o manipulador de console do Windows; o encerramento abrupto pode pular a limpeza.",
            "警告：未能安装 Windows 控制台控制处理程序；异常终止可能跳过清理步骤。",
            "警告：Windows コンソール制御ハンドラーの登録に失敗しました。強制終了時にクリーンアップが実行されない可能性があります。",
        ],
    )
}

// ---------------------------------------------------------------------------
// Localized CLI argument-validation errors (`args.rs`, `KB-15A2-02`)
// ---------------------------------------------------------------------------

#[must_use]
pub const fn err_arg_format_encrypt_only(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "--format is only valid for 'encrypt' (decrypt auto-detects container format)",
            "--format допустим только для 'encrypt' (decrypt определяет формат контейнера автоматически)",
            "--format ist nur für 'encrypt' gültig (decrypt erkennt das Containerformat automatisch)",
            "--format n'est valide que pour 'encrypt' (decrypt détecte automatiquement le format du conteneur)",
            "--format solo es válido para 'encrypt' (decrypt detecta automáticamente el formato del contenedor)",
            "--format é válido apenas para 'encrypt' (decrypt detecta automaticamente o formato do contêiner)",
            "--format 仅适用于 'encrypt'（decrypt 会自动检测容器格式）",
            "--format は 'encrypt' でのみ有効です（decrypt はコンテナ形式を自動検出します）",
        ],
    )
}

#[must_use]
pub fn err_arg_shred_source_encrypt_only(enc_cmd: &str, dec_cmd: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!(
            "--shred-source is only valid for '{enc_cmd}' (never allowed during '{dec_cmd}')"
        ),
        Lang::Ru => format!(
            "--shred-source допустим только для '{enc_cmd}' (никогда не разрешён при '{dec_cmd}')"
        ),
        Lang::De => format!(
            "--shred-source ist nur für '{enc_cmd}' gültig (bei '{dec_cmd}' niemals erlaubt)"
        ),
        Lang::Fr => format!(
            "--shred-source n'est valide que pour '{enc_cmd}' (jamais autorisé pendant '{dec_cmd}')"
        ),
        Lang::Es => format!(
            "--shred-source solo es válido para '{enc_cmd}' (nunca permitido durante '{dec_cmd}')"
        ),
        Lang::PtBr => format!(
            "--shred-source é válido apenas para '{enc_cmd}' (nunca permitido durante '{dec_cmd}')"
        ),
        Lang::ZhCn => format!("--shred-source 仅适用于 '{enc_cmd}'（执行 '{dec_cmd}' 时绝不允许）"),
        Lang::Ja => format!(
            "--shred-source は '{enc_cmd}' でのみ有効です（'{dec_cmd}' では使用できません）"
        ),
    }
}

#[must_use]
pub const fn err_arg_allow_legacy_tfs1_decrypt_only(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "--allow-legacy-tfs1 is only valid for 'decrypt' (use --format tfs1 for opt-in legacy encrypt)",
            "--allow-legacy-tfs1 допустим только для 'decrypt' (для явного устаревшего шифрования используйте --format tfs1)",
            "--allow-legacy-tfs1 ist nur für 'decrypt' gültig (für veraltete Verschlüsselung --format tfs1 verwenden)",
            "--allow-legacy-tfs1 n'est valide que pour 'decrypt' (utilisez --format tfs1 pour le chiffrement hérité volontaire)",
            "--allow-legacy-tfs1 solo es válido para 'decrypt' (use --format tfs1 para cifrado heredado opcional)",
            "--allow-legacy-tfs1 é válido apenas para 'decrypt' (use --format tfs1 para criptografia legada opcional)",
            "--allow-legacy-tfs1 仅适用于 'decrypt'（如需旧版加密请使用 --format tfs1）",
            "--allow-legacy-tfs1 は 'decrypt' でのみ有効です（レガシー暗号化には --format tfs1 を使用してください）",
        ],
    )
}

#[must_use]
pub const fn err_arg_extract_entry_needs_all(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "extract-entry requires <INPUT> <ENTRY_PATH> <OUTPUT>",
            "extract-entry требует аргументы <ВХОД> <ПУТЬ_В_АРХИВЕ> <ВЫХОД>",
            "extract-entry erfordert <EINGABE> <EINTRAGSPFAD> <AUSGABE>",
            "extract-entry requiert <ENTRÉE> <CHEMIN_ENTRÉE> <SORTIE>",
            "extract-entry requiere <ENTRADA> <RUTA_ENTRADA> <SALIDA>",
            "extract-entry requer <ENTRADA> <CAMINHO_ENTRADA> <SAÍDA>",
            "extract-entry 需要参数 <输入> <条目路径> <输出>",
            "extract-entry には <入力> <エントリパス> <出力> が必要です",
        ],
    )
}

#[must_use]
pub const fn err_arg_extract_entry_needs_entry_and_output(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "extract-entry requires <ENTRY_PATH> and <OUTPUT>",
            "extract-entry требует аргументы <ПУТЬ_В_АРХИВЕ> и <ВЫХОД>",
            "extract-entry erfordert <EINTRAGSPFAD> und <AUSGABE>",
            "extract-entry requiert <CHEMIN_ENTRÉE> et <SORTIE>",
            "extract-entry requiere <RUTA_ENTRADA> y <SALIDA>",
            "extract-entry requer <CAMINHO_ENTRADA> e <SAÍDA>",
            "extract-entry 需要参数 <条目路径> 和 <输出>",
            "extract-entry には <エントリパス> と <出力> が必要です",
        ],
    )
}

#[must_use]
pub const fn err_arg_extract_entry_needs_output(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "extract-entry requires <OUTPUT> argument",
            "extract-entry требует аргумент <ВЫХОД>",
            "extract-entry erfordert das Argument <AUSGABE>",
            "extract-entry requiert l'argument <SORTIE>",
            "extract-entry requiere el argumento <SALIDA>",
            "extract-entry requer o argumento <SAÍDA>",
            "extract-entry 需要 <输出> 参数",
            "extract-entry には <出力> 引数が必要です",
        ],
    )
}

#[must_use]
pub const fn err_arg_extra_positional(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "unexpected extra positional argument (pass passwords via interactive prompt, --password-stdin, --password-file, or --password-env)",
            "неожиданный лишний позиционный аргумент (передавайте пароли через интерактивный ввод, --password-stdin, --password-file или --password-env)",
            "unerwartetes zusätzliches Positionsargument (Passwörter über interaktive Eingabe, --password-stdin, --password-file oder --password-env übergeben)",
            "argument positionnel supplémentaire inattendu (transmettez les mots de passe via la saisie interactive, --password-stdin, --password-file ou --password-env)",
            "argumento posicional adicional inesperado (pase las contraseñas mediante entrada interactiva, --password-stdin, --password-file o --password-env)",
            "argumento posicional extra inesperado (informe senhas via entrada interativa, --password-stdin, --password-file ou --password-env)",
            "意外的多余位置参数（请通过交互输入、--password-stdin、--password-file 或 --password-env 传递密码）",
            "予期しない余分な位置引数です（パスワードは対話入力、--password-stdin、--password-file、または --password-env で指定してください）",
        ],
    )
}

#[must_use]
pub const fn err_arg_pack_zip_needs_input_and_output(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "pack-zip requires at least one <INPUT> and a final <OUTPUT.zip.tfs2>",
            "pack-zip требует хотя бы один <ВХОД> и итоговый <ВЫХОД.zip.tfs2>",
            "pack-zip erfordert mindestens eine <EINGABE> und ein abschließendes <AUSGABE.zip.tfs2>",
            "pack-zip requiert au moins une <ENTRÉE> et une destination finale <SORTIE.zip.tfs2>",
            "pack-zip requiere al menos una <ENTRADA> y un <SALIDA.zip.tfs2> final",
            "pack-zip requer pelo menos uma <ENTRADA> e um <SAÍDA.zip.tfs2> final",
            "pack-zip 至少需要一个 <输入> 和最终的 <输出.zip.tfs2>",
            "pack-zip には 1 つ以上の <入力> と末尾の <出力.zip.tfs2> が必要です",
        ],
    )
}

#[must_use]
pub const fn err_arg_pack_zip_needs_output(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "pack-zip requires a final <OUTPUT.zip.tfs2>",
            "pack-zip требует итоговый аргумент <ВЫХОД.zip.tfs2>",
            "pack-zip erfordert ein abschließendes <AUSGABE.zip.tfs2>",
            "pack-zip requiert une destination finale <SORTIE.zip.tfs2>",
            "pack-zip requiere un <SALIDA.zip.tfs2> final",
            "pack-zip requer um <SAÍDA.zip.tfs2> final",
            "pack-zip 需要最终的 <输出.zip.tfs2>",
            "pack-zip には末尾の <出力.zip.tfs2> が必要です",
        ],
    )
}

#[must_use]
pub const fn err_arg_unsupported_filter(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "unsupported --filter value (expected all, text, photos, docs, media, archives)",
            "неподдерживаемое значение --filter (ожидается all, text, photos, docs, media, archives)",
            "nicht unterstützter --filter-Wert (erwartet: all, text, photos, docs, media, archives)",
            "valeur --filter non prise en charge (attendu : all, text, photos, docs, media, archives)",
            "valor --filter no compatible (se esperaba all, text, photos, docs, media, archives)",
            "valor --filter não suportado (esperado: all, text, photos, docs, media, archives)",
            "不支持的 --filter 值（可选：all, text, photos, docs, media, archives）",
            "未対応の --filter 値です（指定可能：all, text, photos, docs, media, archives）",
        ],
    )
}

#[must_use]
pub const fn err_arg_unknown_pq_action(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "unknown pq action (expected keygen, inspect, encrypt, decrypt, backup-import, backup-export)",
            "неизвестное действие pq (ожидается keygen, inspect, encrypt, decrypt, backup-import, backup-export)",
            "unbekannte pq-Aktion (erwartet: keygen, inspect, encrypt, decrypt, backup-import, backup-export)",
            "action pq inconnue (attendu : keygen, inspect, encrypt, decrypt, backup-import, backup-export)",
            "acción pq desconocida (se esperaba keygen, inspect, encrypt, decrypt, backup-import, backup-export)",
            "ação pq desconhecida (esperado: keygen, inspect, encrypt, decrypt, backup-import, backup-export)",
            "未知的 pq 操作（可选：keygen, inspect, encrypt, decrypt, backup-import, backup-export）",
            "不明な pq アクションです（指定可能：keygen, inspect, encrypt, decrypt, backup-import, backup-export）",
        ],
    )
}

#[must_use]
pub const fn err_arg_pq_keygen_needs_vault(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "pq keygen requires --vault <VAULT.ssbk> (plaintext PQ seeds are never written to disk)",
            "pq keygen требует --vault <СЕЙФ.ssbk> (незашифрованные сиды PQ никогда не записываются на диск)",
            "pq keygen erfordert --vault <TRESOR.ssbk> (Klartext-PQ-Seeds werden niemals auf Datenträger geschrieben)",
            "pq keygen requiert --vault <COFFRE.ssbk> (les graines PQ en clair ne sont jamais écrites sur disque)",
            "pq keygen requiere --vault <BÓVEDA.ssbk> (las semillas PQ en claro nunca se escriben en disco)",
            "pq keygen requer --vault <COFRE.ssbk> (sementes PQ em texto claro nunca são gravadas no disco)",
            "pq keygen 需要 --vault <密钥库.ssbk>（明文后量子种子绝不会写入磁盘）",
            "pq keygen には --vault <保管庫.ssbk> が必要です（平文の PQ シードはディスクに保存されません）",
        ],
    )
}

#[must_use]
pub const fn err_arg_pq_encrypt_needs_recipient(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "pq encrypt requires at least one --recipient <SOSPK1_OR_SSPK_FILE>",
            "pq encrypt требует хотя бы один --recipient <SOSPK1_ИЛИ_SSPK_ФАЙЛ>",
            "pq encrypt erfordert mindestens einen --recipient <SOSPK1_ODER_SSPK_DATEI>",
            "pq encrypt requiert au moins un --recipient <SOSPK1_OU_FICHIER_SSPK>",
            "pq encrypt requiere al menos un --recipient <SOSPK1_O_ARCHIVO_SSPK>",
            "pq encrypt requer pelo menos um --recipient <SOSPK1_OU_ARQUIVO_SSPK>",
            "pq encrypt 至少需要一个 --recipient <SOSPK1_或_SSPK文件>",
            "pq encrypt には 1 つ以上の --recipient <SOSPK1_または_SSPKファイル> が必要です",
        ],
    )
}

#[must_use]
pub const fn err_arg_pq_decrypt_needs_vault(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "pq decrypt requires --vault <VAULT.ssbk>",
            "pq decrypt требует --vault <СЕЙФ.ssbk>",
            "pq decrypt erfordert --vault <TRESOR.ssbk>",
            "pq decrypt requiert --vault <COFFRE.ssbk>",
            "pq decrypt requiere --vault <BÓVEDA.ssbk>",
            "pq decrypt requer --vault <COFRE.ssbk>",
            "pq decrypt 需要 --vault <密钥库.ssbk>",
            "pq decrypt には --vault <保管庫.ssbk> が必要です",
        ],
    )
}

#[must_use]
pub const fn err_arg_unknown_age_action(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "unknown age action (expected keygen, inspect, encrypt, decrypt)",
            "неизвестное действие age (ожидается keygen, inspect, encrypt, decrypt)",
            "unbekannte age-Aktion (erwartet: keygen, inspect, encrypt, decrypt)",
            "action age inconnue (attendu : keygen, inspect, encrypt, decrypt)",
            "acción age desconocida (se esperaba keygen, inspect, encrypt, decrypt)",
            "ação age desconhecida (esperado: keygen, inspect, encrypt, decrypt)",
            "未知的 age 操作（可选：keygen, inspect, encrypt, decrypt）",
            "不明な age アクションです（指定可能：keygen, inspect, encrypt, decrypt）",
        ],
    )
}

#[must_use]
pub const fn err_arg_age_encrypt_conflict(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "age encrypt cannot combine --passphrase with --recipient (age-encryption.org/v1 spec)",
            "age encrypt не позволяет совмещать --passphrase и --recipient (спецификация age-encryption.org/v1)",
            "age encrypt kann --passphrase nicht mit --recipient kombinieren (age-encryption.org/v1-Spezifikation)",
            "age encrypt ne peut pas combiner --passphrase et --recipient (spécification age-encryption.org/v1)",
            "age encrypt no puede combinar --passphrase con --recipient (especificación age-encryption.org/v1)",
            "age encrypt não pode combinar --passphrase com --recipient (especificação age-encryption.org/v1)",
            "age encrypt 不能同时使用 --passphrase 和 --recipient（age-encryption.org/v1 规范）",
            "age encrypt では --passphrase と --recipient を併用できません（age-encryption.org/v1 仕様）",
        ],
    )
}

#[must_use]
pub const fn err_arg_age_encrypt_needs_target(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "age encrypt requires either --recipient <age1...> or --passphrase",
            "age encrypt требует --recipient <age1...> или --passphrase",
            "age encrypt erfordert entweder --recipient <age1...> oder --passphrase",
            "age encrypt requiert soit --recipient <age1...>, soit --passphrase",
            "age encrypt requiere --recipient <age1...> o --passphrase",
            "age encrypt requer --recipient <age1...> ou --passphrase",
            "age encrypt 需要 --recipient <age1...> 或 --passphrase",
            "age encrypt には --recipient <age1...> または --passphrase が必要です",
        ],
    )
}

#[must_use]
pub const fn err_arg_missing_input(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "missing required <INPUT> argument",
            "отсутствует обязательный аргумент <ВХОД>",
            "erforderliches Argument <EINGABE> fehlt",
            "argument requis <ENTRÉE> manquant",
            "falta el argumento obligatorio <ENTRADA>",
            "argumento obrigatório <ENTRADA> ausente",
            "缺少必需的 <输入> 参数",
            "必須の <入力> 引数がありません",
        ],
    )
}

#[must_use]
pub const fn err_arg_missing_input_and_output(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "missing required <INPUT> and <OUTPUT> arguments",
            "отсутствуют обязательные аргументы <ВХОД> и <ВЫХОД>",
            "erforderliche Argumente <EINGABE> und <AUSGABE> fehlen",
            "arguments requis <ENTRÉE> et <SORTIE> manquants",
            "faltan los argumentos obligatorios <ENTRADA> y <SALIDA>",
            "argumentos obrigatórios <ENTRADA> e <SAÍDA> ausentes",
            "缺少必需的 <输入> 和 <输出> 参数",
            "必須の <入力> と <出力> 引数がありません",
        ],
    )
}

#[must_use]
pub const fn err_arg_missing_output(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "missing required <OUTPUT> argument",
            "отсутствует обязательный аргумент <ВЫХОД>",
            "erforderliches Argument <AUSGABE> fehlt",
            "argument requis <SORTIE> manquant",
            "falta el argumento obligatorio <SALIDA>",
            "argumento obrigatório <SAÍDA> ausente",
            "缺少必需的 <输出> 参数",
            "必須の <出力> 引数がありません",
        ],
    )
}

#[must_use]
pub fn err_arg_unexpected_positional(context: Option<&str>, lang: Lang) -> String {
    context.map_or_else(
        || {
            String::from(pick(
                lang,
                [
                    "unexpected positional argument",
                    "неожиданный позиционный аргумент",
                    "unerwartetes Positionsargument",
                    "argument positionnel inattendu",
                    "argumento posicional inesperado",
                    "argumento posicional inesperado",
                    "意外的位置参数",
                    "予期しない位置引数です",
                ],
            ))
        },
        |ctx| match lang {
            Lang::En => format!("unexpected positional argument for {ctx}"),
            Lang::Ru => format!("неожиданный позиционный аргумент для {ctx}"),
            Lang::De => format!("unerwartetes Positionsargument für {ctx}"),
            Lang::Fr => format!("argument positionnel inattendu pour {ctx}"),
            Lang::Es | Lang::PtBr => format!("argumento posicional inesperado para {ctx}"),
            Lang::ZhCn => format!("{ctx} 收到意外的位置参数"),
            Lang::Ja => format!("{ctx} に予期しない位置引数があります"),
        },
    )
}

#[must_use]
pub const fn err_arg_multiple_password_sources(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "specify at most one password source (--password-stdin, --password-file, or --password-env)",
            "укажите не более одного источника пароля (--password-stdin, --password-file или --password-env)",
            "höchstens eine Passwortquelle angeben (--password-stdin, --password-file oder --password-env)",
            "spécifiez au maximum une source de mot de passe (--password-stdin, --password-file ou --password-env)",
            "especifique como máximo una fuente de contraseña (--password-stdin, --password-file o --password-env)",
            "especifique no máximo uma fonte de senha (--password-stdin, --password-file ou --password-env)",
            "最多只能指定一个密码来源（--password-stdin、--password-file 或 --password-env）",
            "パスワードの指定方法は 1 つだけにしてください（--password-stdin、--password-file、または --password-env）",
        ],
    )
}

#[must_use]
pub fn err_arg_requires_non_empty(flag: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("{flag} requires a non-empty value"),
        Lang::Ru => format!("{flag} требует непустое значение"),
        Lang::De => format!("{flag} erfordert einen nicht leeren Wert"),
        Lang::Fr => format!("{flag} requiert une valeur non vide"),
        Lang::Es => format!("{flag} requiere un valor no vacío"),
        Lang::PtBr => format!("{flag} requer um valor não vazio"),
        Lang::ZhCn => format!("{flag} 需要非空值"),
        Lang::Ja => format!("{flag} には空でない値が必要です"),
    }
}

#[must_use]
pub const fn err_arg_unsupported_format(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "unsupported --format value (expected 'tfs2', 'tfs1', or 'sos-tfs1')",
            "неподдерживаемое значение --format (ожидается 'tfs2', 'tfs1' или 'sos-tfs1')",
            "nicht unterstützter --format-Wert (erwartet: 'tfs2', 'tfs1' oder 'sos-tfs1')",
            "valeur --format non prise en charge (attendu : 'tfs2', 'tfs1' ou 'sos-tfs1')",
            "valor --format no compatible (se esperaba 'tfs2', 'tfs1' o 'sos-tfs1')",
            "valor --format não suportado (esperado: 'tfs2', 'tfs1' ou 'sos-tfs1')",
            "不支持的 --format 值（可选：'tfs2'、'tfs1' 或 'sos-tfs1'）",
            "未対応の --format 値です（指定可能：'tfs2'、'tfs1'、または 'sos-tfs1'）",
        ],
    )
}

#[must_use]
pub const fn err_arg_unsupported_suite(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "unsupported --suite value (expected 'pqa' or 'pqb')",
            "неподдерживаемое значение --suite (ожидается 'pqa' или 'pqb')",
            "nicht unterstützter --suite-Wert (erwartet: 'pqa' oder 'pqb')",
            "valeur --suite non prise en charge (attendu : 'pqa' ou 'pqb')",
            "valor --suite no compatible (se esperaba 'pqa' o 'pqb')",
            "valor --suite não suportado (esperado: 'pqa' ou 'pqb')",
            "不支持的 --suite 值（可选：'pqa' 或 'pqb'）",
            "未対応の --suite 値です（指定可能：'pqa' または 'pqb'）",
        ],
    )
}

#[must_use]
pub const fn err_arg_invalid_work_factor(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "invalid scrypt work factor (expected integer 1..=22)",
            "некорректный параметр стойкости scrypt (ожидается целое число 1..=22)",
            "ungültiger scrypt-Kostenfaktor (erwartet: ganze Zahl 1..=22)",
            "facteur de travail scrypt invalide (entier attendu : 1..=22)",
            "factor de trabajo scrypt no válido (se esperaba un entero 1..=22)",
            "fator de trabalho scrypt inválido (esperado inteiro 1..=22)",
            "无效的 scrypt 工作因子（需要 1..=22 的整数）",
            "無効な scrypt ワークファクターです（1..=22 の整数を指定してください）",
        ],
    )
}

#[must_use]
pub const fn err_arg_invalid_encrypt_work_factor(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "invalid scrypt work factor (expected integer 16..=20)",
            "некорректный параметр стойкости scrypt (ожидается целое число 16..=20)",
            "ungültiger scrypt-Kostenfaktor (erwartet: ganze Zahl 16..=20)",
            "facteur de travail scrypt invalide (entier attendu : 16..=20)",
            "factor de trabajo scrypt no válido (se esperaba un entero 16..=20)",
            "fator de trabalho scrypt inválido (esperado inteiro 16..=20)",
            "无效的 scrypt 工作因子（需要 16..=20 的整数）",
            "無効な scrypt ワークファクターです（16..=20 の整数を指定してください）",
        ],
    )
}

#[must_use]
pub const fn err_arg_work_factor_range(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "scrypt work factor must be between 1 and 22",
            "параметр стойкости scrypt должен быть от 1 до 22",
            "scrypt-Kostenfaktor muss zwischen 1 und 22 liegen",
            "le facteur de travail scrypt doit être compris entre 1 et 22",
            "el factor de trabajo scrypt debe estar entre 1 y 22",
            "o fator de trabalho scrypt deve estar entre 1 e 22",
            "scrypt 工作因子必须在 1 到 22 之间",
            "scrypt ワークファクターは 1 から 22 の範囲で指定してください",
        ],
    )
}

#[must_use]
pub const fn err_arg_encrypt_work_factor_range(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "scrypt work factor for encryption must be between 16 and 20",
            "параметр стойкости scrypt для шифрования должен быть от 16 до 20",
            "scrypt-Kostenfaktor für die Verschlüsselung muss zwischen 16 und 20 liegen",
            "le facteur de travail scrypt pour le chiffrement doit être compris entre 16 et 20",
            "el factor de trabajo scrypt para cifrar debe estar entre 16 y 20",
            "o fator de trabalho scrypt para criptografar deve estar entre 16 e 20",
            "加密用的 scrypt 工作因子必须在 16 到 20 之间",
            "暗号化用の scrypt ワークファクターは 16 から 20 の範囲で指定してください",
        ],
    )
}

#[must_use]
pub const fn err_arg_invalid_threads(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "invalid --threads value (expected positive integer >= 1)",
            "некорректное значение --threads (ожидается положительное целое число >= 1)",
            "ungültiger --threads-Wert (erwartet: positive ganze Zahl >= 1)",
            "valeur --threads invalide (entier positif >= 1 attendu)",
            "valor --threads no válido (se esperaba un entero positivo >= 1)",
            "valor --threads inválido (esperado inteiro positivo >= 1)",
            "无效的 --threads 值（需要 >= 1 的正整数）",
            "無効な --threads 値です（1 以上の正の整数を指定してください）",
        ],
    )
}

#[must_use]
pub const fn err_arg_threads_min_one(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            "--threads must be at least 1",
            "значение --threads должно быть не меньше 1",
            "--threads muss mindestens 1 sein",
            "--threads doit être au moins égal à 1",
            "--threads debe ser al menos 1",
            "--threads deve ser pelo menos 1",
            "--threads 必须至少为 1",
            "--threads は 1 以上である必要があります",
        ],
    )
}

// ---------------------------------------------------------------------------
// Localized `--help` usage text for all 8 locales
// ---------------------------------------------------------------------------

const USAGE_EN: &str = "\
PcCryptor CLI — Offline authenticated encryption & SendOtherSocials PC Companion\n\
\n\
USAGE:\n\
  pccryptor-cli [--lang <CODE>] encrypt       <INPUT> <OUTPUT> [OPTIONS]\n\
  pccryptor-cli [--lang <CODE>] decrypt       <INPUT> <OUTPUT> [OPTIONS]\n\
  pccryptor-cli [--lang <CODE>] verify        <INPUT> [OPTIONS]\n\
  pccryptor-cli [--lang <CODE>] info          <INPUT>\n\
  pccryptor-cli [--lang <CODE>] list-archive  <INPUT> [OPTIONS]\n\
  pccryptor-cli [--lang <CODE>] extract-entry <INPUT> <ENTRY_PATH> <OUTPUT> [OPTIONS]\n\
  pccryptor-cli [--lang <CODE>] pack-zip      <INPUT>... <OUTPUT.zip.tfs2> [OPTIONS]\n\
  pccryptor-cli [--lang <CODE>] pq            <keygen|inspect|encrypt|decrypt|backup-import|backup-export> [OPTIONS]\n\
  pccryptor-cli [--lang <CODE>] age           <keygen|inspect|encrypt|decrypt> [OPTIONS]\n\
\n\
OPTIONS:\n\
  --lang <en|ru|de|fr|es|pt-BR|zh-CN|ja>  Interface language (also PCCRYPTOR_LANG; default: OS UI -> en)\n\
  --format <tfs2|tfs1|sos-tfs1>  Container format for encrypt (default: tfs2; decrypt auto-detects)\n\
  --overwrite                    Allow replacing existing destination files (default: reject)\n\
  --shred-source                 Opt-in: after atomic sync + crypto verification, best-effort shred source (OFF by default)\n\
  --skip-symlinks                Skip symlinks/junctions inside directories (default: reject)\n\
  --threads <N>                  Worker thread count for directory batches (default: auto)\n\
  --password-stdin               Read password from stdin into locked memory\n\
  --password-file <PATH>         Read password from regular file into locked memory\n\
  --password-env <VAR>           Read password from environment variable into locked memory\n\
  --archive-password-file <PATH> Inner ZIP/.7z password file (for nested-password archives)\n\
  --archive-password-env <VAR>   Inner ZIP/.7z password env var\n\
  --vault <VAULT.ssbk>           PQ key vault for SSP1 archives/verify\n\
  --identity <FILE>              age X25519 identity file for .age archives/verify\n\
  --search <QUERY>               Case-insensitive filename filter for list-archive\n\
  --filter <all|text|photos|docs|media|archives>  File type filter for list-archive\n\
  --store                        Pack ZIP entries uncompressed (Store) for streaming media\n\
  --archives                     Also verify inner ZIP/.7z/.tar.* CRC/integrity in verify mode\n\
  --no-confirm                   Skip interactive password confirmation during encrypt/pack-zip\n\
  --require-mac                  In verify mode, fail on unauthenticated legacy TFS1 files\n\
  --allow-legacy-tfs1            Explicit opt-in to decrypt/verify/browse unauthenticated legacy TFS1\n\
  --allow-weak-zipcrypto         Explicit opt-in to decrypt weak legacy PKWARE ZipCrypto archive entries\n\
  -q, --quiet                    Suppress progress output (errors still print to stderr)\n\
  -h, --help                     Show this help message\n\
  -V, --version                  Show version information\n\
\n\
PQ SUBCOMMANDS (SendOtherSocials SSP1 v1/v2 & .ssbk):\n\
  pq keygen --vault <VAULT.ssbk> [--suite pqa|pqb] [--alias <NAME>] [--export-sspk <FILE>]\n\
  pq inspect <INPUT.ssp>\n\
  pq encrypt <INPUT> <OUTPUT.ssp> --recipient <SOSPK1_OR_SSPK_FILE>... [--no-hint] [--overwrite] [--shred-source]\n\
  pq decrypt <INPUT.ssp> <OUTPUT> --vault <VAULT.ssbk> [--overwrite] [PASSWORD_OPT]\n\
  pq backup-import <VAULT.ssbk> [PASSWORD_OPT]\n\
  pq backup-export <SRC.ssbk> <DST.ssbk> [--overwrite] [PASSWORD_OPT]\n\
\n\
AGE SUBCOMMANDS (age-encryption.org/v1):\n\
  age keygen [--out <IDENTITY_FILE>] [--overwrite]\n\
  age inspect <INPUT.age>\n\
  age encrypt <INPUT> <OUTPUT.age> (--recipient <age1...|FILE>... | --passphrase) [--armor] [--overwrite] [--shred-source]\n\
  age decrypt <INPUT.age> <OUTPUT> [--identity <FILE>...] [--max-work-factor <N>] [--overwrite]\n\
\n\
SECURITY NOTE:\n\
  Passing passwords via command-line flags (--password / -p) is intentionally forbidden.";

const USAGE_RU: &str = "\
PcCryptor CLI — автономное аутентифицированное шифрование и ПК-компаньон SendOtherSocials\n\
\n\
ИСПОЛЬЗОВАНИЕ:\n\
  pccryptor-cli [--lang <КОД>] encrypt       <ВХОД> <ВЫХОД> [ОПЦИИ]\n\
  pccryptor-cli [--lang <КОД>] decrypt       <ВХОД> <ВЫХОД> [ОПЦИИ]\n\
  pccryptor-cli [--lang <КОД>] verify        <ВХОД> [ОПЦИИ]\n\
  pccryptor-cli [--lang <КОД>] info          <ВХОД>\n\
  pccryptor-cli [--lang <КОД>] list-archive  <ВХОД> [ОПЦИИ]\n\
  pccryptor-cli [--lang <КОД>] extract-entry <ВХОД> <ПУТЬ_В_АРХИВЕ> <ВЫХОД> [ОПЦИИ]\n\
  pccryptor-cli [--lang <КОД>] pack-zip      <ВХОД>... <ВЫХОД.zip.tfs2> [ОПЦИИ]\n\
  pccryptor-cli [--lang <КОД>] pq            <keygen|inspect|encrypt|decrypt|backup-import|backup-export> [ОПЦИИ]\n\
  pccryptor-cli [--lang <КОД>] age           <keygen|inspect|encrypt|decrypt> [ОПЦИИ]\n\
\n\
ОПЦИИ:\n\
  --lang <en|ru|de|fr|es|pt-BR|zh-CN|ja>  Язык интерфейса (также PCCRYPTOR_LANG; по умолчанию: язык ОС -> en)\n\
  --format <tfs2|tfs1|sos-tfs1>  Формат контейнера для encrypt (по умолчанию: tfs2; decrypt автоопределяет)\n\
  --overwrite                    Разрешить перезапись существующих целевых файлов (по умолчанию: запрет)\n\
  --shred-source                 Опционально: после sync_all и криптопроверки уничтожить исходник шреддером (ВЫКЛ по умолчанию)\n\
  --skip-symlinks                Пропускать симлинки/junctions в папках (по умолчанию: отклонять)\n\
  --threads <N>                  Число потоков для пакетной обработки папок (по умолчанию: авто)\n\
  --password-stdin               Читать пароль из stdin в заблокированную память\n\
  --password-file <ПУТЬ>         Читать пароль из обычного файла в заблокированную память\n\
  --password-env <ПЕРЕМЕННАЯ>    Читать пароль из переменной окружения в заблокированную память\n\
  --archive-password-file <ПУТЬ> Файл пароля внутреннего ZIP/.7z\n\
  --archive-password-env <ПЕРЕМ> Переменная окружения пароля внутреннего ZIP/.7z\n\
  --vault <СЕЙФ.ssbk>            Сейф постквантовых ключей для SSP1\n\
  --identity <ФАЙЛ>              Файл ключа age X25519 для .age\n\
  --search <ЗАПРОС>              Фильтр имён файлов без учёта регистра для list-archive\n\
  --filter <all|text|photos|docs|media|archives>  Фильтр типа файлов для list-archive\n\
  --store                        Упаковать ZIP без сжатия (Store) для потокового медиа\n\
  --archives                     Также проверять CRC/целостность внутренних ZIP/.7z/.tar.* в verify\n\
  --no-confirm                   Пропустить повторный ввод пароля при encrypt/pack-zip\n\
  --require-mac                  В режиме verify отклонять устаревшие TFS1 без MAC\n\
  --allow-legacy-tfs1            Явное разрешение для устаревших TFS1 без MAC\n\
  --allow-weak-zipcrypto         Явное разрешение для слабого устаревшего PKWARE ZipCrypto\n\
  -q, --quiet                    Скрыть вывод прогресса (ошибки выводятся в stderr)\n\
  -h, --help                     Показать эту справку\n\
  -V, --version                  Показать версию программы\n\
\n\
ПОДКОМАНДЫ PQ (SendOtherSocials SSP1 v1/v2 и .ssbk):\n\
  pq keygen --vault <СЕЙФ.ssbk> [--suite pqa|pqb] [--alias <ИМЯ>] [--export-sspk <ФАЙЛ>]\n\
  pq inspect <ВХОД.ssp>\n\
  pq encrypt <ВХОД> <ВЫХОД.ssp> --recipient <SOSPK1_ИЛИ_SSPK_ФАЙЛ>... [--no-hint] [--overwrite] [--shred-source]\n\
  pq decrypt <ВХОД.ssp> <ВЫХОД> --vault <СЕЙФ.ssbk> [--overwrite] [ОПЦИЯ_ПАРОЛЯ]\n\
  pq backup-import <СЕЙФ.ssbk> [ОПЦИЯ_ПАРОЛЯ]\n\
  pq backup-export <ИСХ.ssbk> <ЦЕЛЬ.ssbk> [--overwrite] [ОПЦИЯ_ПАРОЛЯ]\n\
\n\
ПОДКОМАНДЫ AGE (age-encryption.org/v1):\n\
  age keygen [--out <ФАЙЛ_КЛЮЧА>] [--overwrite]\n\
  age inspect <ВХОД.age>\n\
  age encrypt <ВХОД> <ВЫХОД.age> (--recipient <age1...|ФАЙЛ>... | --passphrase) [--armor] [--overwrite] [--shred-source]\n\
  age decrypt <ВХОД.age> <ВЫХОД> [--identity <ФАЙЛ>...] [--max-work-factor <N>] [--overwrite]\n\
\n\
ПРИМЕЧАНИЕ ПО БЕЗОПАСНОСТИ:\n\
  Передача паролей через аргументы командной строки (--password / -p) намеренно запрещена.";

const USAGE_DE: &str = "\
PcCryptor CLI — Offline-Verschlüsselung & SendOtherSocials PC-Begleiter\n\
\n\
VERWENDUNG:\n\
  pccryptor-cli [--lang <CODE>] encrypt       <QUELLE> <ZIEL> [OPTIONEN]\n\
  pccryptor-cli [--lang <CODE>] decrypt       <QUELLE> <ZIEL> [OPTIONEN]\n\
  pccryptor-cli [--lang <CODE>] verify        <QUELLE> [OPTIONEN]\n\
  pccryptor-cli [--lang <CODE>] info          <QUELLE>\n\
  pccryptor-cli [--lang <CODE>] list-archive  <QUELLE> [OPTIONEN]\n\
  pccryptor-cli [--lang <CODE>] extract-entry <QUELLE> <EINTRAG> <ZIEL> [OPTIONEN]\n\
  pccryptor-cli [--lang <CODE>] pack-zip      <QUELLE>... <ZIEL.zip.tfs2> [OPTIONEN]\n\
  pccryptor-cli [--lang <CODE>] pq            <keygen|inspect|encrypt|decrypt|backup-import|backup-export> [OPTIONEN]\n\
  pccryptor-cli [--lang <CODE>] age           <keygen|inspect|encrypt|decrypt> [OPTIONEN]\n\
\n\
OPTIONEN:\n\
  --lang <en|ru|de|fr|es|pt-BR|zh-CN|ja>  Sprache (auch PCCRYPTOR_LANG; Standard: OS-Sprache -> en)\n\
  --format <tfs2|tfs1|sos-tfs1>  Containerformat für encrypt (Standard: tfs2; decrypt erkennt automatisch)\n\
  --overwrite                    Vorhandene Zieldateien überschreiben (Standard: ablehnen)\n\
  --shred-source                 Optional: Quelle nach sync_all und Kryptoprüfung schreddern (Standard: AUS)\n\
  --skip-symlinks                Symlinks/Junctions in Ordnern überspringen (Standard: ablehnen)\n\
  --threads <N>                  Anzahl der Arbeitsthreads für Ordner (Standard: automatisch)\n\
  --password-stdin               Passwort von stdin in gesperrten Speicher lesen\n\
  --password-file <PFAD>         Passwort aus regulärer Datei lesen\n\
  --password-env <VAR>           Passwort aus Umgebungsvariable lesen\n\
  --archive-password-file <PFAD> Passwortdatei für inneres ZIP/.7z\n\
  --archive-password-env <VAR>   Umgebungsvariable für inneres ZIP/.7z\n\
  --vault <TRESOR.ssbk>          PQ-Schlüsseltresor für SSP1\n\
  --identity <DATEI>             age-X25519-Identitätsdatei für .age\n\
  --search <SUCHE>               Dateinamenfilter für list-archive\n\
  --filter <all|text|photos|docs|media|archives>  Dateitypfilter für list-archive\n\
  --store                        ZIP unkomprimiert (Store) für Streaming-Medien packen\n\
  --archives                     Innere Archive (ZIP/.7z/.tar.*) in verify mitprüfen\n\
  --no-confirm                   Interaktive Passwortbestätigung überspringen\n\
  --require-mac                  Unauthentifizierte TFS1-Dateien in verify ablehnen\n\
  --allow-legacy-tfs1            Veraltetes TFS1 ohne MAC ausdrücklich erlauben\n\
  --allow-weak-zipcrypto         Schwaches PKWARE ZipCrypto ausdrücklich erlauben\n\
  -q, --quiet                    Fortschrittsausgabe unterdrücken (Fehler bleiben auf stderr)\n\
  -h, --help                     Diese Hilfe anzeigen\n\
  -V, --version                  Versionsinformation anzeigen\n\
\n\
PQ-UNTERBEFEHLE (SendOtherSocials SSP1 v1/v2 & .ssbk):\n\
  pq keygen --vault <TRESOR.ssbk> [--suite pqa|pqb] [--alias <NAME>] [--export-sspk <DATEI>]\n\
  pq inspect <QUELLE.ssp>\n\
  pq encrypt <QUELLE> <ZIEL.ssp> --recipient <SOSPK1_ODER_SSPK_DATEI>... [--no-hint] [--overwrite] [--shred-source]\n\
  pq decrypt <QUELLE.ssp> <ZIEL> --vault <TRESOR.ssbk> [--overwrite] [PASSWORT_OPT]\n\
  pq backup-import <TRESOR.ssbk> [PASSWORT_OPT]\n\
  pq backup-export <QUELLE.ssbk> <ZIEL.ssbk> [--overwrite] [PASSWORT_OPT]\n\
\n\
AGE-UNTERBEFEHLE (age-encryption.org/v1):\n\
  age keygen [--out <IDENTITÄTSDATEI>] [--overwrite]\n\
  age inspect <QUELLE.age>\n\
  age encrypt <QUELLE> <ZIEL.age> (--recipient <age1...|DATEI>... | --passphrase) [--armor] [--overwrite] [--shred-source]\n\
  age decrypt <QUELLE.age> <ZIEL> [--identity <DATEI>...] [--max-work-factor <N>] [--overwrite]\n\
\n\
SICHERHEITSHINWEIS:\n\
  Passwörter über Befehlszeilenflags (--password / -p) sind absichtlich verboten.";

const USAGE_FR: &str = "\
PcCryptor CLI — Chiffrement authentifié hors ligne et compagnon PC SendOtherSocials\n\
\n\
UTILISATION :\n\
  pccryptor-cli [--lang <CODE>] encrypt       <SOURCE> <CIBLE> [OPTIONS]\n\
  pccryptor-cli [--lang <CODE>] decrypt       <SOURCE> <CIBLE> [OPTIONS]\n\
  pccryptor-cli [--lang <CODE>] verify        <SOURCE> [OPTIONS]\n\
  pccryptor-cli [--lang <CODE>] info          <SOURCE>\n\
  pccryptor-cli [--lang <CODE>] list-archive  <SOURCE> [OPTIONS]\n\
  pccryptor-cli [--lang <CODE>] extract-entry <SOURCE> <ENTRÉE> <CIBLE> [OPTIONS]\n\
  pccryptor-cli [--lang <CODE>] pack-zip      <SOURCE>... <CIBLE.zip.tfs2> [OPTIONS]\n\
  pccryptor-cli [--lang <CODE>] pq            <keygen|inspect|encrypt|decrypt|backup-import|backup-export> [OPTIONS]\n\
  pccryptor-cli [--lang <CODE>] age           <keygen|inspect|encrypt|decrypt> [OPTIONS]\n\
\n\
OPTIONS :\n\
  --lang <en|ru|de|fr|es|pt-BR|zh-CN|ja>  Langue (aussi PCCRYPTOR_LANG ; défaut : langue OS -> en)\n\
  --format <tfs2|tfs1|sos-tfs1>  Format de conteneur pour encrypt (défaut : tfs2)\n\
  --overwrite                    Autoriser l'écrasement des fichiers existants (défaut : refus)\n\
  --shred-source                 Optionnel : détruire la source après vérification cryptographique (DÉSACTIVÉ par défaut)\n\
  --skip-symlinks                Ignorer les liens symboliques dans les dossiers (défaut : refus)\n\
  --threads <N>                  Nombre de threads de travail (défaut : auto)\n\
  --password-stdin               Lire le mot de passe depuis stdin en mémoire verrouillée\n\
  --password-file <CHEMIN>       Lire le mot de passe depuis un fichier ordinaire\n\
  --password-env <VAR>           Lire le mot de passe depuis une variable d'environnement\n\
  --archive-password-file <CHEM> Fichier de mot de passe pour ZIP/.7z interne\n\
  --archive-password-env <VAR>   Variable d'environnement pour ZIP/.7z interne\n\
  --vault <COFFRE.ssbk>          Coffre de clés PQ pour SSP1\n\
  --identity <FICHIER>           Fichier d'identité age X25519\n\
  --search <REQUÊTE>             Filtre de nom pour list-archive\n\
  --filter <all|text|photos|docs|media|archives>  Filtre de type pour list-archive\n\
  --store                        Empaqueter ZIP sans compression (Store) pour médias en continu\n\
  --archives                     Vérifier aussi l'intégrité des archives internes dans verify\n\
  --no-confirm                   Ignorer la confirmation interactive du mot de passe\n\
  --require-mac                  Refuser les fichiers TFS1 sans MAC dans verify\n\
  --allow-legacy-tfs1            Autoriser explicitement TFS1 hérité sans MAC\n\
  --allow-weak-zipcrypto         Autoriser explicitement le chiffrement faible PKWARE ZipCrypto\n\
  -q, --quiet                    Masquer la progression (les erreurs restent sur stderr)\n\
  -h, --help                     Afficher cette aide\n\
  -V, --version                  Afficher la version\n\
\n\
SOUS-COMMANDES PQ (SendOtherSocials SSP1 v1/v2 et .ssbk) :\n\
  pq keygen --vault <COFFRE.ssbk> [--suite pqa|pqb] [--alias <NOM>] [--export-sspk <FICHIER>]\n\
  pq inspect <SOURCE.ssp>\n\
  pq encrypt <SOURCE> <CIBLE.ssp> --recipient <SOSPK1_OU_FICHIER_SSPK>... [--no-hint] [--overwrite] [--shred-source]\n\
  pq decrypt <SOURCE.ssp> <CIBLE> --vault <COFFRE.ssbk> [--overwrite] [OPT_MOT_DE_PASSE]\n\
  pq backup-import <COFFRE.ssbk> [OPT_MOT_DE_PASSE]\n\
  pq backup-export <SRC.ssbk> <DST.ssbk> [--overwrite] [OPT_MOT_DE_PASSE]\n\
\n\
SOUS-COMMANDES AGE (age-encryption.org/v1) :\n\
  age keygen [--out <FICHIER_IDENTITÉ>] [--overwrite]\n\
  age inspect <SOURCE.age>\n\
  age encrypt <SOURCE> <CIBLE.age> (--recipient <age1...|FICHIER>... | --passphrase) [--armor] [--overwrite] [--shred-source]\n\
  age decrypt <SOURCE.age> <CIBLE> [--identity <FICHIER>...] [--max-work-factor <N>] [--overwrite]\n\
\n\
NOTE DE SÉCURITÉ :\n\
  Passer des mots de passe en arguments (--password / -p) est volontairement interdit.";

const USAGE_ES: &str = "\
PcCryptor CLI — Cifrado autenticado sin conexión y compañero de PC SendOtherSocials\n\
\n\
USO:\n\
  pccryptor-cli [--lang <CÓDIGO>] encrypt       <ENTRADA> <SALIDA> [OPCIONES]\n\
  pccryptor-cli [--lang <CÓDIGO>] decrypt       <ENTRADA> <SALIDA> [OPCIONES]\n\
  pccryptor-cli [--lang <CÓDIGO>] verify        <ENTRADA> [OPCIONES]\n\
  pccryptor-cli [--lang <CÓDIGO>] info          <ENTRADA>\n\
  pccryptor-cli [--lang <CÓDIGO>] list-archive  <ENTRADA> [OPCIONES]\n\
  pccryptor-cli [--lang <CÓDIGO>] extract-entry <ENTRADA> <RUTA> <SALIDA> [OPCIONES]\n\
  pccryptor-cli [--lang <CÓDIGO>] pack-zip      <ENTRADA>... <SALIDA.zip.tfs2> [OPCIONES]\n\
  pccryptor-cli [--lang <CÓDIGO>] pq            <keygen|inspect|encrypt|decrypt|backup-import|backup-export> [OPCIONES]\n\
  pccryptor-cli [--lang <CÓDIGO>] age           <keygen|inspect|encrypt|decrypt> [OPCIONES]\n\
\n\
OPCIONES:\n\
  --lang <en|ru|de|fr|es|pt-BR|zh-CN|ja>  Idioma (también PCCRYPTOR_LANG; por defecto: SO -> en)\n\
  --format <tfs2|tfs1|sos-tfs1>  Formato para encrypt (por defecto: tfs2; decrypt detecta automáticamente)\n\
  --overwrite                    Permitir sobrescribir archivos existentes (por defecto: rechazar)\n\
  --shred-source                 Opcional: triturar origen tras sync y verificación criptográfica (DESACTIVADO por defecto)\n\
  --skip-symlinks                Omitir enlaces simbólicos en carpetas (por defecto: rechazar)\n\
  --threads <N>                  Hilos de trabajo para carpetas (por defecto: automático)\n\
  --password-stdin               Leer contraseña desde stdin en memoria bloqueada\n\
  --password-file <RUTA>         Leer contraseña desde un archivo regular\n\
  --password-env <VAR>           Leer contraseña desde una variable de entorno\n\
  --archive-password-file <RUTA> Archivo de contraseña para ZIP/.7z interno\n\
  --archive-password-env <VAR>   Variable de entorno para ZIP/.7z interno\n\
  --vault <BÓVEDA.ssbk>          Bóveda de claves PQ para SSP1\n\
  --identity <ARCHIVO>           Archivo de identidad age X25519\n\
  --search <CONSULTA>            Filtro de nombre para list-archive\n\
  --filter <all|text|photos|docs|media|archives>  Filtro de tipo para list-archive\n\
  --store                        Empaquetar ZIP sin compresión (Store) para streaming\n\
  --archives                     Verificar también archivos comprimidos internos (ZIP/.7z/.tar.*) en verify\n\
  --no-confirm                   Omitir confirmación interactiva de contraseña\n\
  --require-mac                  Rechazar archivos TFS1 sin MAC en verify\n\
  --allow-legacy-tfs1            Permitir explícitamente TFS1 heredado sin MAC\n\
  --allow-weak-zipcrypto         Permitir explícitamente PKWARE ZipCrypto débil\n\
  -q, --quiet                    Ocultar progreso (los errores siguen en stderr)\n\
  -h, --help                     Mostrar esta ayuda\n\
  -V, --version                  Mostrar información de versión\n\
\n\
SUBCOMANDOS PQ (SendOtherSocials SSP1 v1/v2 y .ssbk):\n\
  pq keygen --vault <BÓVEDA.ssbk> [--suite pqa|pqb] [--alias <NOMBRE>] [--export-sspk <ARCHIVO>]\n\
  pq inspect <ENTRADA.ssp>\n\
  pq encrypt <ENTRADA> <SALIDA.ssp> --recipient <SOSPK1_O_ARCHIVO_SSPK>... [--no-hint] [--overwrite] [--shred-source]\n\
  pq decrypt <ENTRADA.ssp> <SALIDA> --vault <BÓVEDA.ssbk> [--overwrite] [OPT_CONTRASEÑA]\n\
  pq backup-import <BÓVEDA.ssbk> [OPT_CONTRASEÑA]\n\
  pq backup-export <ORIG.ssbk> <DEST.ssbk> [--overwrite] [OPT_CONTRASEÑA]\n\
\n\
SUBCOMANDOS AGE (age-encryption.org/v1):\n\
  age keygen [--out <ARCHIVO_IDENTIDAD>] [--overwrite]\n\
  age inspect <ENTRADA.age>\n\
  age encrypt <ENTRADA> <SALIDA.age> (--recipient <age1...|ARCHIVO>... | --passphrase) [--armor] [--overwrite] [--shred-source]\n\
  age decrypt <ENTRADA.age> <SALIDA> [--identity <ARCHIVO>...] [--max-work-factor <N>] [--overwrite]\n\
\n\
NOTA DE SEGURIDAD:\n\
  Pasar contraseñas en la línea de comandos (--password / -p) está prohibido intencionalmente.";

const USAGE_PT_BR: &str = "\
PcCryptor CLI — Criptografia autenticada offline e companheiro de PC SendOtherSocials\n\
\n\
USO:\n\
  pccryptor-cli [--lang <CÓDIGO>] encrypt       <ENTRADA> <SAÍDA> [OPÇÕES]\n\
  pccryptor-cli [--lang <CÓDIGO>] decrypt       <ENTRADA> <SAÍDA> [OPÇÕES]\n\
  pccryptor-cli [--lang <CÓDIGO>] verify        <ENTRADA> [OPÇÕES]\n\
  pccryptor-cli [--lang <CÓDIGO>] info          <ENTRADA>\n\
  pccryptor-cli [--lang <CÓDIGO>] list-archive  <ENTRADA> [OPÇÕES]\n\
  pccryptor-cli [--lang <CÓDIGO>] extract-entry <ENTRADA> <CAMINHO> <SAÍDA> [OPÇÕES]\n\
  pccryptor-cli [--lang <CÓDIGO>] pack-zip      <ENTRADA>... <SAÍDA.zip.tfs2> [OPÇÕES]\n\
  pccryptor-cli [--lang <CÓDIGO>] pq            <keygen|inspect|encrypt|decrypt|backup-import|backup-export> [OPÇÕES]\n\
  pccryptor-cli [--lang <CÓDIGO>] age           <keygen|inspect|encrypt|decrypt> [OPÇÕES]\n\
\n\
OPÇÕES:\n\
  --lang <en|ru|de|fr|es|pt-BR|zh-CN|ja>  Idioma (também PCCRYPTOR_LANG; padrão: idioma do SO -> en)\n\
  --format <tfs2|tfs1|sos-tfs1>  Formato para encrypt (padrão: tfs2; decrypt detecta automaticamente)\n\
  --overwrite                    Permitir substituir arquivos existentes (padrão: recusar)\n\
  --shred-source                 Opcional: destruir origem após sync e verificação criptográfica (DESATIVADO por padrão)\n\
  --skip-symlinks                Ignorar links simbólicos em pastas (padrão: recusar)\n\
  --threads <N>                  Número de threads para pastas (padrão: automático)\n\
  --password-stdin               Ler senha da entrada padrão em memória bloqueada\n\
  --password-file <CAMINHO>      Ler senha de um arquivo comum\n\
  --password-env <VAR>           Ler senha de uma variável de ambiente\n\
  --archive-password-file <CAM>  Arquivo de senha para ZIP/.7z interno\n\
  --archive-password-env <VAR>   Variável de ambiente para ZIP/.7z interno\n\
  --vault <COFRE.ssbk>           Cofre de chaves PQ para SSP1\n\
  --identity <ARQUIVO>           Arquivo de identidade age X25519\n\
  --search <CONSULTA>            Filtro de nome para list-archive\n\
  --filter <all|text|photos|docs|media|archives>  Filtro de tipo para list-archive\n\
  --store                        Empacotar ZIP sem compressão (Store) para mídia em streaming\n\
  --archives                     Verificar também arquivos compactados internos (ZIP/.7z/.tar.*) em verify\n\
  --no-confirm                   Pular confirmação interativa de senha\n\
  --require-mac                  Recusar arquivos TFS1 sem MAC em verify\n\
  --allow-legacy-tfs1            Permitir explicitamente TFS1 legado sem MAC\n\
  --allow-weak-zipcrypto         Permitir explicitamente PKWARE ZipCrypto fraco\n\
  -q, --quiet                    Suprimir progresso (erros continuam no stderr)\n\
  -h, --help                     Exibir esta ajuda\n\
  -V, --version                  Exibir versão\n\
\n\
SUBCOMANDOS PQ (SendOtherSocials SSP1 v1/v2 e .ssbk):\n\
  pq keygen --vault <COFRE.ssbk> [--suite pqa|pqb] [--alias <NOME>] [--export-sspk <ARQUIVO>]\n\
  pq inspect <ENTRADA.ssp>\n\
  pq encrypt <ENTRADA> <SAÍDA.ssp> --recipient <SOSPK1_OU_ARQUIVO_SSPK>... [--no-hint] [--overwrite] [--shred-source]\n\
  pq decrypt <ENTRADA.ssp> <SAÍDA> --vault <COFRE.ssbk> [--overwrite] [OPT_SENHA]\n\
  pq backup-import <COFRE.ssbk> [OPT_SENHA]\n\
  pq backup-export <ORIG.ssbk> <DEST.ssbk> [--overwrite] [OPT_SENHA]\n\
\n\
SUBCOMANDOS AGE (age-encryption.org/v1):\n\
  age keygen [--out <ARQUIVO_IDENTIDADE>] [--overwrite]\n\
  age inspect <ENTRADA.age>\n\
  age encrypt <ENTRADA> <SAÍDA.age> (--recipient <age1...|ARQUIVO>... | --passphrase) [--armor] [--overwrite] [--shred-source]\n\
  age decrypt <ENTRADA.age> <SAÍDA> [--identity <ARQUIVO>...] [--max-work-factor <N>] [--overwrite]\n\
\n\
NOTA DE SEGURANÇA:\n\
  Passar senhas por linha de comando (--password / -p) é proibido intencionalmente.";

const USAGE_ZH_CN: &str = "\
PcCryptor CLI — 离线认证加密工具与 SendOtherSocials 电脑伴侣\n\
\n\
用法：\n\
  pccryptor-cli [--lang <代码>] encrypt       <输入> <输出> [选项]\n\
  pccryptor-cli [--lang <代码>] decrypt       <输入> <输出> [选项]\n\
  pccryptor-cli [--lang <代码>] verify        <输入> [选项]\n\
  pccryptor-cli [--lang <代码>] info          <输入>\n\
  pccryptor-cli [--lang <代码>] list-archive  <输入> [选项]\n\
  pccryptor-cli [--lang <代码>] extract-entry <输入> <条目路径> <输出> [选项]\n\
  pccryptor-cli [--lang <代码>] pack-zip      <输入>... <输出.zip.tfs2> [选项]\n\
  pccryptor-cli [--lang <代码>] pq            <keygen|inspect|encrypt|decrypt|backup-import|backup-export> [选项]\n\
  pccryptor-cli [--lang <代码>] age           <keygen|inspect|encrypt|decrypt> [选项]\n\
\n\
选项：\n\
  --lang <en|ru|de|fr|es|pt-BR|zh-CN|ja>  界面语言（亦支持 PCCRYPTOR_LANG；默认：系统语言 -> en）\n\
  --format <tfs2|tfs1|sos-tfs1>  加密容器格式（默认：tfs2；decrypt 自动识别）\n\
  --overwrite                    允许覆盖已存在的目标文件（默认：拒绝）\n\
  --shred-source                 可选：原子落盘并完成加密校验后粉碎源文件（默认关闭）\n\
  --skip-symlinks                跳过目录中的符号链接/联接点（默认：拒绝）\n\
  --threads <N>                  批量目录处理的工作线程数（默认：自动）\n\
  --password-stdin               从 stdin 读取密码到锁定内存\n\
  --password-file <路径>         从常规文件读取密码到锁定内存\n\
  --password-env <变量>          从环境变量读取密码到锁定内存\n\
  --archive-password-file <路径> 内部 ZIP/.7z 密码文件\n\
  --archive-password-env <变量>  内部 ZIP/.7z 密码环境变量\n\
  --vault <密钥库.ssbk>          用于 SSP1 的后量子密钥库\n\
  --identity <文件>              用于 .age 的 X25519 密钥文件\n\
  --search <关键词>              list-archive 文件名筛选（不区分大小写）\n\
  --filter <all|text|photos|docs|media|archives>  list-archive 文件类型筛选\n\
  --store                        以无压缩（Store）方式打包 ZIP 以支持流式媒体\n\
  --archives                     在 verify 模式下同时校验内部 ZIP/.7z/.tar.* 完整性\n\
  --no-confirm                   encrypt/pack-zip 时跳过交互式二次确认密码\n\
  --require-mac                  在 verify 模式下拒绝无 MAC 的旧版 TFS1 文件\n\
  --allow-legacy-tfs1            明确允许处理无 MAC 的旧版 TFS1\n\
  --allow-weak-zipcrypto         明确允许读取较弱的旧版 PKWARE ZipCrypto 条目\n\
  -q, --quiet                    静默进度输出（错误仍输出到 stderr）\n\
  -h, --help                     显示此帮助信息\n\
  -V, --version                  显示版本信息\n\
\n\
PQ 子命令（SendOtherSocials SSP1 v1/v2 与 .ssbk）：\n\
  pq keygen --vault <密钥库.ssbk> [--suite pqa|pqb] [--alias <别名>] [--export-sspk <文件>]\n\
  pq inspect <输入.ssp>\n\
  pq encrypt <输入> <输出.ssp> --recipient <SOSPK1或SSPK文件>... [--no-hint] [--overwrite] [--shred-source]\n\
  pq decrypt <输入.ssp> <输出> --vault <密钥库.ssbk> [--overwrite] [密码选项]\n\
  pq backup-import <密钥库.ssbk> [密码选项]\n\
  pq backup-export <源.ssbk> <目标.ssbk> [--overwrite] [密码选项]\n\
\n\
AGE 子命令（age-encryption.org/v1）：\n\
  age keygen [--out <密钥文件>] [--overwrite]\n\
  age inspect <输入.age>\n\
  age encrypt <输入> <输出.age> (--recipient <age1...|文件>... | --passphrase) [--armor] [--overwrite] [--shred-source]\n\
  age decrypt <输入.age> <输出> [--identity <文件>...] [--max-work-factor <N>] [--overwrite]\n\
\n\
安全说明：\n\
  出于安全考虑，禁止通过命令行参数（--password / -p）传递密码。";

const USAGE_JA: &str = "\
PcCryptor CLI — オフライン認証暗号化ツール＆SendOtherSocials PC コンパニオン\n\
\n\
使い方：\n\
  pccryptor-cli [--lang <コード>] encrypt       <入力> <出力> [オプション]\n\
  pccryptor-cli [--lang <コード>] decrypt       <入力> <出力> [オプション]\n\
  pccryptor-cli [--lang <コード>] verify        <入力> [オプション]\n\
  pccryptor-cli [--lang <コード>] info          <入力>\n\
  pccryptor-cli [--lang <コード>] list-archive  <入力> [オプション]\n\
  pccryptor-cli [--lang <コード>] extract-entry <入力> <エントリ> <出力> [オプション]\n\
  pccryptor-cli [--lang <コード>] pack-zip      <入力>... <出力.zip.tfs2> [オプション]\n\
  pccryptor-cli [--lang <コード>] pq            <keygen|inspect|encrypt|decrypt|backup-import|backup-export> [オプション]\n\
  pccryptor-cli [--lang <コード>] age           <keygen|inspect|encrypt|decrypt> [オプション]\n\
\n\
オプション：\n\
  --lang <en|ru|de|fr|es|pt-BR|zh-CN|ja>  表示言語（PCCRYPTOR_LANG も可、既定：OS 言語 -> en）\n\
  --format <tfs2|tfs1|sos-tfs1>  encrypt 時のコンテナ形式（既定：tfs2、decrypt は自動判定）\n\
  --overwrite                    既存の保存先ファイルの上書きを許可（既定：拒否）\n\
  --shred-source                 任意：同期と暗号検証の後に元ファイルをシュレッド（既定：OFF）\n\
  --skip-symlinks                フォルダ内のシンボリックリンク等をスキップ（既定：拒否）\n\
  --threads <N>                  フォルダ処理のワーカースレッド数（既定：自動）\n\
  --password-stdin               標準入力からロック済みメモリへパスワードを読み込み\n\
  --password-file <パス>         通常ファイルからパスワードを読み込み\n\
  --password-env <変数名>        環境変数からパスワードを読み込み\n\
  --archive-password-file <パス> 内部 ZIP/.7z 用パスワードファイル\n\
  --archive-password-env <変数>  内部 ZIP/.7z 用パスワード環境変数\n\
  --vault <保管庫.ssbk>          SSP1 用の耐量子鍵保管庫\n\
  --identity <ファイル>          .age 用の X25519 秘密鍵ファイル\n\
  --search <検索語>              list-archive のファイル名フィルター\n\
  --filter <all|text|photos|docs|media|archives>  list-archive の種類フィルター\n\
  --store                        ストリーミング再生用に ZIP を無圧縮（Store）で格納\n\
  --archives                     verify 時に内部 ZIP/.7z/.tar.* の整合性も検証\n\
  --no-confirm                   encrypt/pack-zip 時の対話式パスワード再確認を省略\n\
  --require-mac                  verify 時に MAC なしのレガシー TFS1 を拒否\n\
  --allow-legacy-tfs1            MAC なしのレガシー TFS1 の処理を明示的に許可\n\
  --allow-weak-zipcrypto         脆弱なレガシー PKWARE ZipCrypto の復号を明示的に許可\n\
  -q, --quiet                    進捗表示を抑制（エラーは stderr に出力）\n\
  -h, --help                     このヘルプを表示\n\
  -V, --version                  バージョン情報を表示\n\
\n\
PQ サブコマンド（SendOtherSocials SSP1 v1/v2 ＆ .ssbk）：\n\
  pq keygen --vault <保管庫.ssbk> [--suite pqa|pqb] [--alias <名前>] [--export-sspk <ファイル>]\n\
  pq inspect <入力.ssp>\n\
  pq encrypt <入力> <出力.ssp> --recipient <SOSPK1またはSSPKファイル>... [--no-hint] [--overwrite] [--shred-source]\n\
  pq decrypt <入力.ssp> <出力> --vault <保管庫.ssbk> [--overwrite] [パスワードオプション]\n\
  pq backup-import <保管庫.ssbk> [パスワードオプション]\n\
  pq backup-export <元.ssbk> <先.ssbk> [--overwrite] [パスワードオプション]\n\
\n\
AGE サブコマンド（age-encryption.org/v1）：\n\
  age keygen [--out <秘密鍵ファイル>] [--overwrite]\n\
  age inspect <入力.age>\n\
  age encrypt <入力> <出力.age> (--recipient <age1...|ファイル>... | --passphrase) [--armor] [--overwrite] [--shred-source]\n\
  age decrypt <入力.age> <出力> [--identity <ファイル>...] [--max-work-factor <N>] [--overwrite]\n\
\n\
セキュリティ注記：\n\
  コマンドライン引数（--password / -p）でのパスワード指定は安全のため禁止されています。";

/// Renders full localized CLI usage text across all Top-8 locales.
#[must_use]
pub const fn usage_text_for_lang(lang: Lang) -> &'static str {
    pick(
        lang,
        [
            USAGE_EN,
            USAGE_RU,
            USAGE_DE,
            USAGE_FR,
            USAGE_ES,
            USAGE_PT_BR,
            USAGE_ZH_CN,
            USAGE_JA,
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use pccryptor_core::ALL_LANGS;

    fn has_cyrillic(s: &str) -> bool {
        s.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c))
    }

    #[test]
    fn cli_i18n_tables_cover_all_8_locales_with_zero_cyrillic_leak_outside_ru() {
        for lang in ALL_LANGS {
            let texts = [
                usage_text_for_lang(lang),
                err_prefix(lang),
                notice_prefix(lang),
                prompt_enter_password(lang),
                prompt_confirm_password(lang),
                err_passwords_mismatch(lang),
                err_invalid_lang(lang),
                err_invalid_utf8_arg(lang),
                err_forbidden_password_arg(lang),
                err_unknown_subcommand(lang),
                cancel_message(0, lang),
                cancel_message(1, lang),
                cancel_message(2, lang),
                note_plain_archive_cli(lang),
            ];
            for txt in texts {
                assert!(!txt.trim().is_empty(), "empty CLI string for {lang:?}");
                if lang != Lang::Ru {
                    assert!(!has_cyrillic(txt), "Cyrillic leak in CLI {lang:?}: {txt:?}");
                }
            }
            let owned = [
                err_unknown_option(None, lang),
                err_unknown_option(Some("pq"), lang),
                shred_storage_notice_line(lang),
                warn_weak_zipcrypto_extracted("secret.txt", lang),
                format_transfer_summary_line(
                    &TransferSummaryFmt {
                        is_encrypt: true,
                        files: 1,
                        total_bytes: 64,
                        elapsed_ms: 5,
                        rate: "1.00 MiB/s",
                        tfs2: 1,
                        tfs1: 0,
                        skipped_symlinks: 0,
                    },
                    lang,
                ),
                format_shredded_summary_line(1, 0, ShredVerifyKind::OnDisk, lang),
                format_shredded_summary_line(1, 0, ShredVerifyKind::Tfs2HmacZipEntry, lang),
                format_single_shredded_line(ShredVerifyKind::SosTfs1HeaderSha256, lang),
                format_single_shredded_line(ShredVerifyKind::Ssp1Aead, lang),
                format_single_shredded_line(ShredVerifyKind::AgeHeaderMacStream, lang),
                warn_verify_deep_weak_zipcrypto(1, lang),
                err_verify_deep_no_supported("empty_dir", lang),
                err_verify_deep_weak_zipcrypto_rejected(1, lang),
                err_verify_deep_failed(1, 1, lang),
                err_verify_deep_legacy_tfs1_rejected(1, lang),
                format_sos_tfs1_encrypted(128, lang),
                format_sos_tfs1_decrypted_zip(128, lang),
                format_sos_tfs1_extracted(1, 128, lang),
                format_age_auto_decrypted(64, lang),
                format_pq_keygen_cancelled_sspk("v.ssbk", "p.sspk", lang),
                format_pq_keygen_warn_sspk_failed(
                    "v.ssbk",
                    "p.sspk",
                    &std::io::Error::new(std::io::ErrorKind::PermissionDenied, "access denied"),
                    lang,
                ),
                format_pq_keygen_summary("PQ-B", "v.ssbk", "abcd", "SOSPK1:x", "SOSFP1:y", lang),
                format_pq_encrypted("in", "out.ssp", true, 2, lang),
                format_pq_decrypted(2, "PQ-B", 64, "a.txt", "out.txt", lang),
                format_pq_vault_summary("v.ssbk", 1, 0, 0, lang),
                format_pq_backup_exported(256, "dst.ssbk", lang),
                format_age_keygen_saved("age1test", "id.agekey", lang),
                format_age_encrypted("in", "out.age", 128, lang),
                format_age_decrypted("in.age", "out", 64, lang),
                pw_err_env_not_set("TEST_VAR", lang),
                pw_err_source_too_large(PwSourceKind::PasswordFile, 65536, lang),
                pw_err_invalid_password(&CryptoError::InvalidPasswordUtf8, lang),
                warn_missing_startup_mitigations(0x01, lang),
                warn_process_dacl_failed(5, lang),
                warn_startup_thread_dacl_failed(1, 5, lang),
                warn_worker_thread_dacl_failed(1, 5, lang),
                warn_virtual_lock_failed(1453, lang),
                String::from(warn_ctrl_c_handler_failed(lang)),
                String::from(pw_err_interactive_windows_only(lang)),
                format_verify_summary_line(
                    &VerifySummaryFmt {
                        files: 1,
                        total_bytes: 64,
                        elapsed_ms: 5,
                        rate: "1.00 MiB/s",
                        tfs2_ok: 1,
                        tfs1_unauth: 0,
                        skipped_symlinks: 0,
                    },
                    lang,
                ),
                warn_decrypt_legacy_tfs1(1, lang),
                format_list_archive_footer("v.zip.tfs2", "ZIP", 2, 2, lang),
                format_extracted_line("a.txt", 10, "out.txt", lang),
                format_packed_zip_line(2, 100, 200, false, "out.zip.tfs2", lang),
                format_cli_crypto_error(&CryptoError::AuthenticationFailed, lang),
                format_cli_crypto_error(&CryptoError::InvalidMagic { found: *b"XXXX" }, lang),
                format_cli_archive_error(&ArchiveError::RarUnsupported, lang),
                // KB-15A2-01: simulated Russian Windows OS-locale I/O messages must NEVER leak
                // Cyrillic into Lang::En or any other non-RU locale.
                format_cli_crypto_error(
                    &CryptoError::Io(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "Системе не удается найти указанный путь. (os error 3)",
                    )),
                    lang,
                ),
                format_cli_crypto_error(
                    &CryptoError::BatchFailed {
                        file: String::from("a.tfs2"),
                        source: Box::new(CryptoError::Io(std::io::Error::new(
                            std::io::ErrorKind::NotFound,
                            "Системе не удается найти указанный путь. (os error 3)",
                        ))),
                    },
                    lang,
                ),
                format_cli_archive_error(
                    &ArchiveError::Io(String::from(
                        "Системе не удается найти указанный путь. (os error 3)",
                    )),
                    lang,
                ),
                format_cli_archive_error(
                    &ArchiveError::Zip(ZipError::Io(String::from(
                        "Системе не удается найти указанный путь. (os error 3)",
                    ))),
                    lang,
                ),
                format_cli_archive_error(
                    &ArchiveError::Crypto(CryptoError::Io(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "Системе не удается найти указанный путь. (os error 3)",
                    ))),
                    lang,
                ),
                pw_err_invalid_password(
                    &CryptoError::Io(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "Системе не удается найти указанный путь. (os error 3)",
                    )),
                    lang,
                ),
                format_pq_keygen_warn_sspk_failed(
                    "v.ssbk",
                    "p.sspk",
                    &std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "Отказано в доступе. (os error 5)",
                    ),
                    lang,
                ),
                // KB-15A2-02: all CLI argument-validation errors across Top-8.
                String::from(err_arg_format_encrypt_only(lang)),
                err_arg_shred_source_encrypt_only("encrypt", "decrypt", lang),
                err_arg_shred_source_encrypt_only("pq encrypt", "pq decrypt", lang),
                err_arg_shred_source_encrypt_only("age encrypt", "age decrypt", lang),
                String::from(err_arg_allow_legacy_tfs1_decrypt_only(lang)),
                String::from(err_arg_extract_entry_needs_all(lang)),
                String::from(err_arg_extract_entry_needs_entry_and_output(lang)),
                String::from(err_arg_extract_entry_needs_output(lang)),
                String::from(err_arg_extra_positional(lang)),
                String::from(err_arg_pack_zip_needs_input_and_output(lang)),
                String::from(err_arg_pack_zip_needs_output(lang)),
                String::from(err_arg_unsupported_filter(lang)),
                String::from(err_arg_unknown_pq_action(lang)),
                String::from(err_arg_pq_keygen_needs_vault(lang)),
                String::from(err_arg_pq_encrypt_needs_recipient(lang)),
                String::from(err_arg_pq_decrypt_needs_vault(lang)),
                String::from(err_arg_unknown_age_action(lang)),
                String::from(err_arg_age_encrypt_conflict(lang)),
                String::from(err_arg_age_encrypt_needs_target(lang)),
                String::from(err_arg_missing_input(lang)),
                String::from(err_arg_missing_input_and_output(lang)),
                String::from(err_arg_missing_output(lang)),
                err_arg_unexpected_positional(None, lang),
                err_arg_unexpected_positional(Some("pq keygen"), lang),
                String::from(err_arg_multiple_password_sources(lang)),
                err_arg_requires_non_empty("--password-env", lang),
                String::from(err_arg_unsupported_format(lang)),
                String::from(err_arg_unsupported_suite(lang)),
                String::from(err_arg_invalid_work_factor(lang)),
                String::from(err_arg_invalid_encrypt_work_factor(lang)),
                String::from(err_arg_work_factor_range(lang)),
                String::from(err_arg_encrypt_work_factor_range(lang)),
                String::from(err_arg_invalid_threads(lang)),
                String::from(err_arg_threads_min_one(lang)),
            ];
            for txt in &owned {
                assert!(
                    !txt.trim().is_empty(),
                    "empty CLI formatted string for {lang:?}"
                );
                if lang != Lang::Ru {
                    assert!(
                        !has_cyrillic(txt),
                        "Cyrillic leak in CLI formatted {lang:?}: {txt:?}"
                    );
                }
            }
            // KB-15A-01: all 8 USAGE texts must include PQ & AGE subcommand sections.
            let usage = usage_text_for_lang(lang);
            assert!(
                usage.contains("pq keygen"),
                "USAGE({lang:?}) missing pq keygen"
            );
            assert!(
                usage.contains("pq decrypt"),
                "USAGE({lang:?}) missing pq decrypt"
            );
            assert!(
                usage.contains("age keygen"),
                "USAGE({lang:?}) missing age keygen"
            );
            assert!(
                usage.contains("age decrypt"),
                "USAGE({lang:?}) missing age decrypt"
            );
            // KB-15A-01: top-level InvalidMagic must NOT emit nested-container wording or double space after CJK colon.
            let bad_magic =
                format_cli_crypto_error(&CryptoError::InvalidMagic { found: *b"BAD!" }, lang);
            for bad in [
                "Nested",
                "Вложенный",
                "Verschachtelter",
                "imbriqué",
                "anidado",
                "aninhado",
                "嵌套",
                "ネスト",
            ] {
                assert!(
                    !bad_magic.contains(bad),
                    "top-level CLI error leaked nested word {bad:?}: {bad_magic:?}"
                );
            }
            if matches!(lang, Lang::ZhCn | Lang::Ja) {
                assert!(
                    !bad_magic.contains("： "),
                    "double space after CJK colon in {lang:?}: {bad_magic:?}"
                );
            }
            // KB-15A-01: InfoLabels trailing space check in Latin/Cyrillic & non-empty values.
            let lbl = info_labels(lang);
            if !matches!(lang, Lang::ZhCn | Lang::Ja) {
                assert!(
                    lbl.expected_size.ends_with(' '),
                    "expected_size missing trailing space in {lang:?}"
                );
                assert!(
                    lbl.recipient_hint.ends_with(' '),
                    "recipient_hint missing trailing space in {lang:?}"
                );
            }
            if lang != Lang::Ru {
                for v in [
                    lbl.tfs1_legacy,
                    lbl.hmac_etm,
                    lbl.no_mac_legacy,
                    lbl.sos_tfs1_fmt,
                    lbl.ssp1_v2_mode,
                    lbl.ssp1_v1_mode,
                    lbl.ssp1_integrity,
                    lbl.age_integrity,
                    lbl.scrypt_yes,
                ] {
                    assert!(
                        !has_cyrillic(v),
                        "Cyrillic leak in InfoLabels({lang:?}): {v:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn crt15_s3_04_cli_non_io_os_errors_and_grammar_are_sanitized_across_top8() {
        let lock33 = "Процесс не может получить доступ к файлу, так как часть этого файла заблокирована другим процессом. (os error 33)";
        let share32 = "Процесс не может получить доступ к файлу, так как этот файл занят другим процессом. (os error 32)";
        for lang in ALL_LANGS {
            let variants = [
                format_cli_archive_error(
                    &ArchiveError::CorruptedArchive {
                        reason: String::from(lock33),
                    },
                    lang,
                ),
                format_cli_archive_error(
                    &ArchiveError::Zip(ZipError::BuildFailed(String::from(share32))),
                    lang,
                ),
                format_cli_crypto_error(&CryptoError::ZipArchiveError(String::from(lock33)), lang),
                format_cli_crypto_error(&CryptoError::RngFailure(String::from(lock33)), lang),
                format_cli_crypto_error(&CryptoError::ThreadPoolError(String::from(share32)), lang),
            ];
            for msg in &variants {
                if lang != Lang::Ru {
                    assert!(
                        !has_cyrillic(msg),
                        "CRT15-S3-02 Cyrillic leak in {lang:?}: {msg:?}"
                    );
                }
            }
            if lang == Lang::En {
                assert!(
                    variants[0].contains("file is in use by another program"),
                    "CorruptedArchive(os error 33) must classify as in-use, got: {:?}",
                    variants[0]
                );
                assert!(
                    !variants[0].contains("not found"),
                    "os error 33 must NOT misclassify as not found: {:?}",
                    variants[0]
                );
                assert!(
                    variants[1].contains("file is in use by another program"),
                    "BuildFailed(os error 32) must classify as in-use, got: {:?}",
                    variants[1]
                );
                assert!(
                    variants[2].contains("file is in use by another program"),
                    "ZipArchiveError(os error 33) must classify as in-use, got: {:?}",
                    variants[2]
                );
            }
        }
        // Check RU/DE/FR/ES/PT-BR grammar fixes (`CRT15-S1-01/02/07`, `CRT15-S2-07/10`).
        assert!(warn_verify_legacy_tfs1(1, Lang::Ru).contains("1 файл — устаревший"));
        assert!(warn_verify_legacy_tfs1(2, Lang::Ru).contains("2 файла — устаревшие"));
        assert!(warn_verify_legacy_tfs1(5, Lang::Ru).contains("5 файлов — устаревшие"));
        assert!(warn_decrypt_legacy_tfs1(1, Lang::Ru).contains("1 файл использовал"));
        assert!(warn_decrypt_legacy_tfs1(3, Lang::Ru).contains("3 файла использовали"));
        assert!(warn_worker_thread_dacl_failed(1, 5, Lang::Ru).contains("1 рабочем потоке"));
        assert!(warn_worker_thread_dacl_failed(2, 5, Lang::Ru).contains("2 рабочих потоках"));
        assert!(
            format_shredded_summary_line(1, 1, ShredVerifyKind::OnDisk, Lang::De)
                .contains("1 Quelldatei geschreddert (1 leerer Quellordner entfernt)")
        );
        assert!(format_list_archive_footer("a.zip", "ZIP", 1, 1, Lang::De).contains("1 Eintrag"));
        assert!(
            format_list_archive_footer("a.zip", "ZIP", 1, 1, Lang::Es)
                .contains("Archivo comprimido:")
                && format_list_archive_footer("a.zip", "ZIP", 1, 1, Lang::Es)
                    .contains("1 entrada mostrada")
        );
        assert!(
            format_list_archive_footer("a.zip", "ZIP", 1, 1, Lang::PtBr)
                .contains("Arquivo compactado:")
                && format_list_archive_footer("a.zip", "ZIP", 1, 1, Lang::PtBr)
                    .contains("1 entrada exibida")
        );
        assert!(
            pw_err_source_too_large(PwSourceKind::PasswordFile, 64, Lang::Fr)
                .contains("depuis le fichier de mot de passe")
        );
        assert!(pw_err_source_too_large(PwSourceKind::EnvVar, 64, Lang::Es)
            .contains("desde la variable de entorno"));
        assert!(
            pw_err_source_too_large(PwSourceKind::PasswordFile, 64, Lang::PtBr)
                .contains("a senha do arquivo de senha")
        );
        assert!(!pw_err_source_too_large(PwSourceKind::Stdin, 64, Lang::PtBr).contains("de de "));

        // Pass 16 closure (`CRT16-S2-01`, `CRT16-S2-03`, `CRT16-S2-04`): ES/PT-BR archive terms,
        // singular/plural agreement, and feminine `VÁLIDA` for `Estructura:` / `Estrutura:`.
        assert_eq!(info_labels(Lang::Es).valid, "VÁLIDA");
        assert_eq!(info_labels(Lang::PtBr).valid, "VÁLIDA");
        assert!(note_plain_archive_cli(Lang::Es).contains("archivo comprimido"));
        assert!(note_plain_archive_cli(Lang::PtBr).contains("arquivo compactado"));
        assert!(usage_text_for_lang(Lang::Es)
            .contains("archivos comprimidos internos (ZIP/.7z/.tar.*)"));
        assert!(usage_text_for_lang(Lang::PtBr)
            .contains("arquivos compactados internos (ZIP/.7z/.tar.*)"));
        assert!(
            format_shredded_summary_line(1, 1, ShredVerifyKind::OnDisk, Lang::Es)
                .contains("Triturado 1 archivo de origen (1 carpeta vacía eliminada)")
        );
        assert!(
            format_shredded_summary_line(2, 3, ShredVerifyKind::OnDisk, Lang::Es)
                .contains("Triturados 2 archivos de origen (3 carpetas vacías eliminadas)")
        );
        assert!(
            format_shredded_summary_line(1, 1, ShredVerifyKind::OnDisk, Lang::PtBr)
                .contains("Destruído 1 arquivo de origem (1 pasta vazia removida)")
        );
        assert!(
            format_shredded_summary_line(2, 3, ShredVerifyKind::OnDisk, Lang::PtBr)
                .contains("Destruídos 2 arquivos de origem (3 pastas vazias removidas)")
        );
        let one_summary = pccryptor_core::VaultAuditSummary {
            total_checked: 1,
            ok_count: 1,
            ..Default::default()
        };
        let two_summary = pccryptor_core::VaultAuditSummary {
            total_checked: 2,
            ok_count: 2,
            ..Default::default()
        };
        assert!(format_verify_deep_summary_line(&one_summary, Lang::Es)
            .starts_with("Verificado 1 archivo:"));
        assert!(format_verify_deep_summary_line(&two_summary, Lang::Es)
            .starts_with("Verificados 2 archivos:"));
        assert!(format_verify_deep_summary_line(&one_summary, Lang::PtBr)
            .starts_with("Verificado 1 arquivo:"));
        assert!(format_verify_deep_summary_line(&two_summary, Lang::PtBr)
            .starts_with("Verificados 2 arquivos:"));
    }

    #[test]
    fn crt17_pass17_singular_plural_archive_terms_cjk_particles_and_info_nouns() {
        // CRT17-S2-01: count = 1 vs count = 2 singular/plural verb & noun agreement across all 8 locales.
        assert!(warn_verify_legacy_tfs1(1, Lang::En).contains("1 file is legacy TFS1"));
        assert!(warn_verify_legacy_tfs1(2, Lang::En).contains("2 files are legacy TFS1"));
        assert!(warn_verify_legacy_tfs1(1, Lang::De).contains("1 Datei ist veraltetes TFS1"));
        assert!(warn_verify_legacy_tfs1(2, Lang::De).contains("2 Dateien sind veraltete TFS1"));
        assert!(warn_verify_legacy_tfs1(0, Lang::Fr).contains("0 fichier est au format"));
        assert!(warn_verify_legacy_tfs1(1, Lang::Fr).contains("1 fichier est au format"));
        assert!(warn_verify_legacy_tfs1(2, Lang::Fr).contains("2 fichiers sont au format"));
        assert!(warn_verify_legacy_tfs1(1, Lang::Es).contains("1 archivo es TFS1 heredado"));
        assert!(warn_verify_legacy_tfs1(2, Lang::Es).contains("2 archivos son TFS1 heredados"));
        assert!(warn_verify_legacy_tfs1(1, Lang::PtBr).contains("1 arquivo é TFS1 legado"));
        assert!(warn_verify_legacy_tfs1(2, Lang::PtBr).contains("2 arquivos são TFS1 legados"));

        assert!(warn_decrypt_legacy_tfs1(1, Lang::En).contains("1 file used legacy TFS1"));
        assert!(warn_decrypt_legacy_tfs1(2, Lang::En).contains("2 files used legacy TFS1"));
        assert!(warn_decrypt_legacy_tfs1(1, Lang::De).contains("1 Datei nutzte"));
        assert!(warn_decrypt_legacy_tfs1(2, Lang::De).contains("2 Dateien nutzten"));
        assert!(warn_decrypt_legacy_tfs1(1, Lang::Fr).contains("1 fichier utilisait"));
        assert!(warn_decrypt_legacy_tfs1(2, Lang::Fr).contains("2 fichiers utilisaient"));
        assert!(warn_decrypt_legacy_tfs1(1, Lang::Es).contains("1 archivo usó"));
        assert!(warn_decrypt_legacy_tfs1(2, Lang::Es).contains("2 archivos usaron"));
        assert!(warn_decrypt_legacy_tfs1(1, Lang::PtBr).contains("1 arquivo usou"));
        assert!(warn_decrypt_legacy_tfs1(2, Lang::PtBr).contains("2 arquivos usaram"));

        // CRT17-S2-01 + CRT17-S2-02: weak ZipCrypto & legacy TFS1 deep verify warnings/errors + ES/PT-BR archive terms.
        assert!(warn_verify_deep_weak_zipcrypto(1, Lang::En).contains("verified 1 archive "));
        assert!(warn_verify_deep_weak_zipcrypto(2, Lang::En).contains("verified 2 archives "));
        assert!(warn_verify_deep_weak_zipcrypto(1, Lang::De).contains("1 Archiv mit"));
        assert!(warn_verify_deep_weak_zipcrypto(2, Lang::De).contains("2 Archive mit"));
        assert!(
            warn_verify_deep_weak_zipcrypto(1, Lang::Fr).contains("1 archive contenant")
                && warn_verify_deep_weak_zipcrypto(1, Lang::Fr).contains("vérifiée (")
        );
        assert!(
            warn_verify_deep_weak_zipcrypto(2, Lang::Fr).contains("2 archives contenant")
                && warn_verify_deep_weak_zipcrypto(2, Lang::Fr).contains("vérifiées (")
        );
        assert!(warn_verify_deep_weak_zipcrypto(1, Lang::Es)
            .contains("se verificó 1 archivo comprimido"));
        assert!(warn_verify_deep_weak_zipcrypto(2, Lang::Es)
            .contains("se verificaron 2 archivos comprimidos"));
        assert!(warn_verify_deep_weak_zipcrypto(1, Lang::PtBr)
            .contains("verificado 1 arquivo compactado"));
        assert!(warn_verify_deep_weak_zipcrypto(2, Lang::PtBr)
            .contains("verificados 2 arquivos compactados"));

        assert!(err_verify_deep_weak_zipcrypto_rejected(1, Lang::Es)
            .contains("se rechazó 1 archivo comprimido"));
        assert!(err_verify_deep_weak_zipcrypto_rejected(2, Lang::Es)
            .contains("se rechazaron 2 archivos comprimidos"));
        assert!(err_verify_deep_weak_zipcrypto_rejected(1, Lang::PtBr)
            .contains("recusado 1 arquivo compactado"));
        assert!(err_verify_deep_weak_zipcrypto_rejected(2, Lang::PtBr)
            .contains("recusados 2 arquivos compactados"));
        assert!(err_verify_deep_weak_zipcrypto_rejected(1, Lang::Fr).contains("rejetée ("));
        assert!(err_verify_deep_weak_zipcrypto_rejected(2, Lang::Fr).contains("rejetées ("));

        assert!(err_verify_deep_legacy_tfs1_rejected(1, Lang::Es)
            .contains("se rechazó 1 archivo TFS1 heredado sin autenticar"));
        assert!(err_verify_deep_legacy_tfs1_rejected(2, Lang::Es)
            .contains("se rechazaron 2 archivos TFS1 heredados sin autenticar"));
        assert!(err_verify_deep_legacy_tfs1_rejected(1, Lang::PtBr)
            .contains("recusado 1 arquivo TFS1 legado não autenticado"));
        assert!(err_verify_deep_legacy_tfs1_rejected(2, Lang::PtBr)
            .contains("recusados 2 arquivos TFS1 legados não autenticados"));
        assert!(err_verify_deep_legacy_tfs1_rejected(1, Lang::Fr)
            .contains("1 fichier TFS1 hérité non authentifié rejeté"));
        assert!(err_verify_deep_legacy_tfs1_rejected(2, Lang::Fr)
            .contains("2 fichiers TFS1 hérités non authentifiés rejetés"));

        // CRT17-S2-02: err_verify_deep_no_supported & SOS TFS1 archive wording + files == 1.
        assert!(err_verify_deep_no_supported("/x", Lang::Es)
            .contains("archivos comprimidos compatibles"));
        assert!(err_verify_deep_no_supported("/x", Lang::PtBr)
            .contains("arquivo compactado compatível"));
        assert!(format_sos_tfs1_extracted(1, 10, Lang::Es).contains(
            "Extraído 1 archivo (10 bytes) del archivo comprimido SendOtherSocials TFS1"
        ));
        assert!(format_sos_tfs1_extracted(2, 10, Lang::Es).contains(
            "Extraídos 2 archivos (10 bytes) del archivo comprimido SendOtherSocials TFS1"
        ));
        assert!(format_sos_tfs1_extracted(1, 10, Lang::PtBr)
            .contains("Extraído 1 arquivo (10 bytes) do arquivo compactado SendOtherSocials TFS1"));
        assert!(format_sos_tfs1_extracted(2, 10, Lang::PtBr).contains(
            "Extraídos 2 arquivos (10 bytes) do arquivo compactado SendOtherSocials TFS1"
        ));
        assert!(format_sos_tfs1_decrypted_zip(10, Lang::Es)
            .contains("Archivo comprimido SendOtherSocials TFS1"));
        assert!(format_sos_tfs1_decrypted_zip(10, Lang::PtBr)
            .contains("Arquivo compactado SendOtherSocials TFS1"));
        assert!(
            err_archive_entry_not_found("a.txt", Lang::Es).contains("en el archivo comprimido.")
        );
        assert!(err_archive_entry_not_found("a.txt", Lang::PtBr).contains("no arquivo compactado."));

        // CRT17-S1-01 & KB-15A4-01: encrypt work factor errors state 16..20 (never 22),
        // while decrypt max-work-factor invalid-integer error keeps 1..=22 across all 8 locales.
        let mut distinct_inv_enc = std::collections::HashSet::new();
        let mut distinct_inv_dec = std::collections::HashSet::new();
        for lang in ALL_LANGS {
            let msg = err_arg_encrypt_work_factor_range(lang);
            assert!(
                msg.contains("16") && msg.contains("20") && !msg.contains("22"),
                "CRT17-S1-01 {lang:?}: {msg:?}"
            );
            let inv_enc = err_arg_invalid_encrypt_work_factor(lang);
            assert!(
                inv_enc.contains("16") && inv_enc.contains("20") && !inv_enc.contains("22"),
                "KB-15A4-01 encrypt invalid work factor {lang:?}: {inv_enc:?}"
            );
            let inv_dec = err_arg_invalid_work_factor(lang);
            assert!(
                inv_dec.contains('1') && inv_dec.contains("22"),
                "KB-15A4-01 decrypt invalid work factor {lang:?}: {inv_dec:?}"
            );
            if lang == Lang::En {
                assert!(inv_enc.starts_with("invalid scrypt work factor"));
                assert!(inv_dec.starts_with("invalid scrypt work factor"));
            }
            if lang != Lang::Ru {
                assert!(
                    !has_cyrillic(inv_enc),
                    "KB-15A4-01 Cyrillic leak: {inv_enc:?}"
                );
                assert!(
                    !has_cyrillic(inv_dec),
                    "KB-15A4-01 Cyrillic leak: {inv_dec:?}"
                );
            }
            if matches!(lang, Lang::ZhCn | Lang::Ja) {
                assert!(!inv_enc.contains("： "), "CJK double space: {inv_enc:?}");
                assert!(!inv_dec.contains("： "), "CJK double space: {inv_dec:?}");
            }
            distinct_inv_enc.insert(inv_enc);
            distinct_inv_dec.insert(inv_dec);
        }
        assert_eq!(distinct_inv_enc.len(), 8);
        assert_eq!(distinct_inv_dec.len(), 8);

        // CRT17-S1-02: DE nominative case `1 leerer Quellordner`.
        assert!(
            format_shredded_summary_line(1, 1, ShredVerifyKind::OnDisk, Lang::De)
                .contains("1 leerer Quellordner entfernt")
        );
        assert!(
            format_shredded_summary_line(2, 2, ShredVerifyKind::OnDisk, Lang::De)
                .contains("2 Quelldateien geschreddert (2 leere Quellordner entfernt)")
        );

        // CRT17-S2-04: FR/ES/PT-BR info mismatch explicitly names file noun.
        assert_eq!(
            info_labels(Lang::Fr).mismatch,
            "NON CONFORME (fichier tronqué ou octets excédentaires)"
        );
        assert_eq!(
            info_labels(Lang::Es).mismatch,
            "DISCREPANCIA (archivo truncado o bytes sobrantes)"
        );
        assert_eq!(
            info_labels(Lang::PtBr).mismatch,
            "DIVERGENTE (arquivo truncado ou bytes extras)"
        );

        // CRT17-S2-05: JA natural particles & ZH-CN zero spurious spaces between Chinese chars.
        let zh_disk = format_shredded_summary_line(1, 0, ShredVerifyKind::OnDisk, Lang::ZhCn);
        assert!(
            zh_disk.starts_with("在磁盘密文校验通过后已粉碎 1 个源文件"),
            "zh_disk={zh_disk:?}"
        );
        assert!(!zh_disk.contains("在 磁盘") && !zh_disk.contains("密文 校验"));
        let zh_single =
            format_single_shredded_line(ShredVerifyKind::SosTfs1HeaderSha256, Lang::ZhCn);
        assert!(
            zh_single
                .starts_with("在文件头、精确大小与磁盘密文 SHA-256 校验通过后已粉碎 1 个源文件"),
            "zh_single={zh_single:?}"
        );
        let ja_disk = format_shredded_summary_line(1, 0, ShredVerifyKind::OnDisk, Lang::Ja);
        assert!(
            ja_disk.starts_with("ディスク上での検証後に元ファイル 1 件をシュレッドしました"),
            "ja_disk={ja_disk:?}"
        );
        for kind in [
            ShredVerifyKind::Tfs2HmacZipEntry,
            ShredVerifyKind::SosTfs1HeaderSha256,
            ShredVerifyKind::Ssp1Aead,
            ShredVerifyKind::AgeHeaderMacStream,
        ] {
            let ja_line = format_single_shredded_line(kind, Lang::Ja);
            assert!(
                ja_line.contains("の検証後に元ファイル 1 件"),
                "CRT17-S2-05 missing の in {kind:?}: {ja_line:?}"
            );
        }
        // Exhaustively verify zero `(s)` / `(en)` / `(es)` remain in any count-formatted output for count=1 or 2.
        for lang in ALL_LANGS {
            for c in [0u64, 1, 2] {
                let samples = [
                    warn_verify_legacy_tfs1(c, lang),
                    warn_decrypt_legacy_tfs1(c, lang),
                    warn_verify_deep_weak_zipcrypto(c, lang),
                    err_verify_deep_weak_zipcrypto_rejected(c, lang),
                    err_verify_deep_legacy_tfs1_rejected(c, lang),
                    format_shredded_summary_line(c, c, ShredVerifyKind::OnDisk, lang),
                    format_sos_tfs1_extracted(usize::try_from(c).unwrap_or(1), c, lang),
                    err_verify_deep_failed(c, c, lang),
                    format_pq_encrypted("a", "b", c > 1, usize::try_from(c).unwrap_or(1), lang),
                    warn_startup_thread_dacl_failed(usize::try_from(c).unwrap_or(1), 5, lang),
                    warn_worker_thread_dacl_failed(usize::try_from(c).unwrap_or(1), 5, lang),
                ];
                for s in &samples {
                    assert!(
                        !s.contains("(s)") && !s.contains("(en)") && !s.contains("(ies)"),
                        "CRT17-S2-01 residual parenthesized plural in {lang:?} (c={c}): {s:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn crt18_s1_01_cli_byte_and_block_unit_pluralization_all_8_locales() {
        // Verify exact singular/plural forms for `0, 1, 2, 4, 5, 11, 21, 22` across ALL 8 locales.
        assert_eq!(plural_bytes_u64(0, Lang::En), "bytes");
        assert_eq!(plural_bytes_u64(1, Lang::En), "byte");
        assert_eq!(plural_bytes_u64(2, Lang::En), "bytes");
        assert_eq!(plural_bytes_u64(5, Lang::En), "bytes");

        assert_eq!(plural_bytes_u64(0, Lang::Ru), "байт");
        assert_eq!(plural_bytes_u64(1, Lang::Ru), "байт");
        assert_eq!(plural_bytes_u64(2, Lang::Ru), "байта");
        assert_eq!(plural_bytes_u64(4, Lang::Ru), "байта");
        assert_eq!(plural_bytes_u64(5, Lang::Ru), "байт");
        assert_eq!(plural_bytes_u64(11, Lang::Ru), "байт");
        assert_eq!(plural_bytes_u64(21, Lang::Ru), "байт");
        assert_eq!(plural_bytes_u64(22, Lang::Ru), "байта");

        assert_eq!(plural_bytes_u64(0, Lang::De), "Bytes");
        assert_eq!(plural_bytes_u64(1, Lang::De), "Byte");
        assert_eq!(plural_bytes_u64(2, Lang::De), "Bytes");

        assert_eq!(plural_bytes_u64(0, Lang::Fr), "octet");
        assert_eq!(plural_bytes_u64(1, Lang::Fr), "octet");
        assert_eq!(plural_bytes_u64(2, Lang::Fr), "octets");

        assert_eq!(plural_bytes_u64(1, Lang::Es), "byte");
        assert_eq!(plural_bytes_u64(2, Lang::Es), "bytes");
        assert_eq!(plural_bytes_u64(1, Lang::PtBr), "byte");
        assert_eq!(plural_bytes_u64(2, Lang::PtBr), "bytes");
        assert_eq!(plural_bytes_u64(1, Lang::ZhCn), "字节");
        assert_eq!(plural_bytes_u64(1, Lang::Ja), "バイト");

        assert_eq!(plural_blocks(0, Lang::En), "blocks");
        assert_eq!(plural_blocks(1, Lang::En), "block");
        assert_eq!(plural_blocks(2, Lang::En), "blocks");
        assert_eq!(plural_blocks(0, Lang::Ru), "блоков");
        assert_eq!(plural_blocks(1, Lang::Ru), "блок");
        assert_eq!(plural_blocks(2, Lang::Ru), "блока");
        assert_eq!(plural_blocks(4, Lang::Ru), "блока");
        assert_eq!(plural_blocks(5, Lang::Ru), "блоков");
        assert_eq!(plural_blocks(11, Lang::Ru), "блоков");
        assert_eq!(plural_blocks(21, Lang::Ru), "блок");
        assert_eq!(plural_blocks(22, Lang::Ru), "блока");
        assert_eq!(plural_blocks(1, Lang::De), "Block");
        assert_eq!(plural_blocks(2, Lang::De), "Blöcke");
        assert_eq!(plural_blocks(0, Lang::Fr), "bloc");
        assert_eq!(plural_blocks(1, Lang::Fr), "bloc");
        assert_eq!(plural_blocks(2, Lang::Fr), "blocs");
        assert_eq!(plural_blocks(1, Lang::Es), "bloque");
        assert_eq!(plural_blocks(2, Lang::Es), "bloques");
        assert_eq!(plural_blocks(1, Lang::PtBr), "bloco");
        assert_eq!(plural_blocks(2, Lang::PtBr), "blocos");
        assert_eq!(plural_blocks(1, Lang::ZhCn), "块");
        assert_eq!(plural_blocks(1, Lang::Ja), "ブロック");

        // Verify live formatted CLI strings use singular for 1 byte and Russian `2 байта`.
        let tf1_en = format_transfer_summary_line(
            &TransferSummaryFmt {
                is_encrypt: true,
                files: 1,
                total_bytes: 1,
                elapsed_ms: 1,
                rate: "1 B/s",
                tfs2: 1,
                tfs1: 0,
                skipped_symlinks: 0,
            },
            Lang::En,
        );
        assert!(tf1_en.contains("(1 byte)"), "tf1_en={tf1_en:?}");
        let tf1_de = format_transfer_summary_line(
            &TransferSummaryFmt {
                is_encrypt: true,
                files: 1,
                total_bytes: 1,
                elapsed_ms: 1,
                rate: "1 B/s",
                tfs2: 1,
                tfs1: 0,
                skipped_symlinks: 0,
            },
            Lang::De,
        );
        assert!(tf1_de.contains("(1 Byte)"), "tf1_de={tf1_de:?}");
        assert!(format_extracted_line("a", 1, "b", Lang::En).contains("(1 byte)"));
        assert!(format_extracted_line("a", 1, "b", Lang::Fr).contains("(1 octet)"));
        assert!(format_age_decrypted("a", "b", 1, Lang::En).contains("1 byte)."));
        assert!(format_age_decrypted("a", "b", 2, Lang::Ru).contains("2 байта)."));
        assert!(format_age_decrypted("a", "b", 5, Lang::Ru).contains("5 байт)."));
        assert!(format_sos_tfs1_extracted(1, 1, Lang::En).contains("(1 byte)"));
        assert!(format_sos_tfs1_extracted(1, 2, Lang::Ru).contains("(2 байта)"));
        assert!(format_pq_decrypted(1, "PQ-A", 1, "a", "b", Lang::De).contains("1 Byte,"));
        assert!(format_pq_backup_exported(1, "v.ssbk", Lang::Fr).contains("(1 octet)"));
        assert!(format_age_auto_decrypted(1, Lang::Es).contains("(1 byte)"));
        assert!(format_age_encrypted("a", "b", 1, Lang::PtBr).contains("1 byte)."));
    }
}
