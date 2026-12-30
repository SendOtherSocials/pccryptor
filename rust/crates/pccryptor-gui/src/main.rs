#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use pccryptor_core::{
    detect_default_lang, harden_process_startup, register_emergency_wipe_hook,
    ZeroizingSystemAllocator,
};
use pccryptor_gui::viewer_security::emergency_clear_protected_clipboard;
use pccryptor_gui::window::{run_desktop_app, WindowConfig};

#[global_allocator]
static GLOBAL_ALLOCATOR: ZeroizingSystemAllocator = ZeroizingSystemAllocator;

// CRT6-H1: Register Loader-Lock-safe PE TLS callback directly in the final executable crate so
// LTO / `--gc-sections` retains `.CRT$XLB` in `OptionalHeader.DataDirectory[9]` on production
// `PcCryptor.exe` (hardening 100% of OS-spawned threads on `DLL_PROCESS_ATTACH` &
// `DLL_THREAD_ATTACH`; omitted strictly under `--cfg pccryptor_forensic_allow_vm_read`).
#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
#[used]
#[link_section = ".CRT$XLB"]
static PCCRYPTOR_TLS_THREAD_DACL_CALLBACK: unsafe extern "system" fn(
    *mut core::ffi::c_void,
    u32,
    *mut core::ffi::c_void,
) = pccryptor_core::pccryptor_tls_thread_dacl_callback;

fn extract_cli_lang_from_args<I, S>(args: I) -> Option<String>
where
    I: IntoIterator<Item = S>,
    S: Into<std::ffi::OsString>,
{
    let mut iter = args.into_iter().map(Into::into);
    let mut last: Option<String> = None;
    while let Some(raw) = iter.next() {
        let Some(arg) = raw.to_str() else {
            continue;
        };
        if arg == "--" {
            break;
        }
        if let Some(val) = arg.strip_prefix("--lang=") {
            last = Some(val.to_owned());
        } else if arg == "--lang" {
            if let Some(next_raw) = iter.next() {
                last = Some(next_raw.to_str().map_or_else(String::new, str::to_owned));
            }
        }
    }
    last
}

fn extract_cli_lang_flag() -> Option<String> {
    extract_cli_lang_from_args(std::env::args_os().skip(1))
}

fn main() {
    // CRT-01 / CRT-02 / CRT-05 / CRT-10 / CRT5-01 / CRT6-H1: Harden DLL search order, suppress
    // WER crash dumps, install panic/exception secret scrubber, enable runtime process mitigations,
    // install unconditional Protected Process & Thread DACLs (`.CRT$XLB` PE TLS callback +
    // startup thread sweep), and raise Windows working-set quota for `VirtualLock` BEFORE UI/secrets.
    let _hardening = harden_process_startup(false);
    register_emergency_wipe_hook(emergency_clear_protected_clipboard);

    let explicit_lang = extract_cli_lang_flag();
    let initial_lang = detect_default_lang(explicit_lang.as_deref());
    pccryptor_gui::i18n_gui::set_active_lang(initial_lang);

    if let Err(code) = run_desktop_app(WindowConfig::default()) {
        std::process::exit(code);
    }
}

#[cfg(test)]
mod tests {
    use super::extract_cli_lang_from_args;
    use pccryptor_core::{detect_default_lang, Lang};
    use std::ffi::OsString;

    #[test]
    fn kb15a_02_last_lang_flag_wins_and_stops_at_double_dash() {
        let picked = extract_cli_lang_from_args(["--lang", "invalid", "--lang", "ja"]);
        assert_eq!(picked.as_deref(), Some("ja"));
        assert_eq!(detect_default_lang(picked.as_deref()), Lang::Ja);

        let eq_picked = extract_cli_lang_from_args(["--lang=de", "--lang=zh-CN"]);
        assert_eq!(eq_picked.as_deref(), Some("zh-CN"));
        assert_eq!(detect_default_lang(eq_picked.as_deref()), Lang::ZhCn);

        let mixed = extract_cli_lang_from_args(["--lang=fr", "--lang", "pt-BR"]);
        assert_eq!(mixed.as_deref(), Some("pt-BR"));
        assert_eq!(detect_default_lang(mixed.as_deref()), Lang::PtBr);

        assert_eq!(
            extract_cli_lang_from_args(["--", "--lang", "ja"]),
            None,
            "`--` must terminate option parsing"
        );
    }

    #[cfg(windows)]
    #[test]
    fn kb15a_02_unpaired_utf16_surrogate_os_args_never_panic() {
        use std::os::windows::ffi::OsStringExt;

        let bad_surrogate = OsString::from_wide(&[0xD800, u16::from(b'x')]);
        let args = vec![
            bad_surrogate.clone(),
            OsString::from("--lang"),
            OsString::from("invalid"),
            bad_surrogate.clone(),
            OsString::from("--lang"),
            OsString::from("ja"),
            bad_surrogate.clone(),
        ];
        let picked = extract_cli_lang_from_args(args);
        assert_eq!(picked.as_deref(), Some("ja"));
        assert_eq!(detect_default_lang(picked.as_deref()), Lang::Ja);

        let bad_val_last = vec![
            OsString::from("--lang"),
            OsString::from("ja"),
            OsString::from("--lang"),
            bad_surrogate,
        ];
        assert_eq!(
            extract_cli_lang_from_args(bad_val_last).as_deref(),
            Some("")
        );
    }
}
