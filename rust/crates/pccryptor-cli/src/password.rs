use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(windows)]
use pccryptor_core::sweep_process_threads_dacl_throttled;
use pccryptor_core::{
    is_reparse_or_symlink, sweep_process_threads_dacl, validate_path_ancestors_no_symlinks,
    LockedBytes,
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::args::PasswordSource;
use crate::i18n_cli::{self, PwSourceKind};

const MAX_PASSWORD_BYTES: usize = 64 * 1024;
const MAX_WIDE_UNITS: usize = MAX_PASSWORD_BYTES;
#[cfg(any(windows, test))]
const CONSOLE_CHUNK_UNITS: usize = 128;

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GetFileType(h_file: windows_sys::Win32::Foundation::HANDLE) -> u32;
    fn PeekNamedPipe(
        h_named_pipe: windows_sys::Win32::Foundation::HANDLE,
        lp_buffer: *mut core::ffi::c_void,
        n_buffer_size: u32,
        lp_bytes_read: *mut u32,
        lp_total_bytes_avail: *mut u32,
        lp_bytes_left_this_message: *mut u32,
    ) -> i32;
    fn WaitForSingleObject(
        h_handle: windows_sys::Win32::Foundation::HANDLE,
        dw_milliseconds: u32,
    ) -> u32;
}

#[cfg(windows)]
fn wait_for_stdin_pipe_readable_while_sweeping(cancel: &AtomicBool) -> io::Result<()> {
    use windows_sys::Win32::Foundation::{GetLastError, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Console::{GetStdHandle, STD_INPUT_HANDLE};

    const FILE_TYPE_PIPE: u32 = 0x0003;
    const ERROR_BROKEN_PIPE: u32 = 109;
    const SWEEP_INTERVAL_MS: u64 = 60;
    const POLL_SLEEP_MS: u64 = 5;

    // SAFETY: `STD_INPUT_HANDLE` is a standard Win32 constant; handle validity is checked below.
    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Ok(());
    }
    // SAFETY: `handle` is the valid non-null standard input handle.
    if unsafe { GetFileType(handle) } != FILE_TYPE_PIPE {
        return Ok(());
    }

    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
        let mut avail: u32 = 0;
        // SAFETY: `handle` is verified `FILE_TYPE_PIPE`; `avail` is a valid writable `u32`
        // out-pointer and unused optional output pointers are null per Win32 `PeekNamedPipe` docs.
        let ok = unsafe {
            PeekNamedPipe(
                handle,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                &raw mut avail,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 {
            // SAFETY: Reads thread-local error immediately after failed `PeekNamedPipe`.
            let err = unsafe { GetLastError() };
            if err == ERROR_BROKEN_PIPE {
                return Ok(());
            }
            return Ok(());
        }
        if avail > 0 {
            return Ok(());
        }
        let _ = sweep_process_threads_dacl_throttled(SWEEP_INTERVAL_MS);
        std::thread::sleep(std::time::Duration::from_millis(POLL_SLEEP_MS));
    }
}

#[cfg(windows)]
fn wait_console_input_while_sweeping(
    handle: windows_sys::Win32::Foundation::HANDLE,
    cancel: &AtomicBool,
) -> Result<(), PasswordError> {
    const WAIT_TIMEOUT: u32 = 0x0000_0102;
    const CONSOLE_WAIT_MS: u32 = 80;
    const SWEEP_INTERVAL_MS: u64 = 80;

    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(PasswordError::Cancelled);
        }
        // SAFETY: `handle` is a verified Win32 console input handle from `GetConsoleMode`.
        let wait = unsafe { WaitForSingleObject(handle, CONSOLE_WAIT_MS) };
        if wait == WAIT_TIMEOUT {
            let _ = sweep_process_threads_dacl_throttled(SWEEP_INTERVAL_MS);
            continue;
        }
        return Ok(());
    }
}

struct StdinSweepingReader<'a> {
    inner: io::StdinLock<'static>,
    cancel: &'a AtomicBool,
}

impl Read for StdinSweepingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        #[cfg(windows)]
        wait_for_stdin_pipe_readable_while_sweeping(self.cancel)?;
        #[cfg(not(windows))]
        let _ = self.cancel;
        self.inner.read(buf)
    }
}

/// Error returned while acquiring a password from console, stdin, file, or environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordError {
    /// Operation was cancelled via Ctrl-C / cooperative cancel flag (`EXIT_CANCELLED = 130`).
    Cancelled,
    /// Human-readable error message containing zero secret bytes.
    Message(String),
}

impl fmt::Display for PasswordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str(i18n_cli::pw_err_cancelled(i18n_cli::cli_lang())),
            Self::Message(msg) => f.write_str(msg),
        }
    }
}

fn format_io_err_for_cli(err: &io::Error, lang: pccryptor_core::Lang) -> String {
    // KB-15A2-01: Never return raw `io::Error::to_string()` even for `Lang::En`, because Windows
    // `FormatMessageW` formats OS errors in the host OS UI locale (leaking Cyrillic into EN).
    pccryptor_core::localize_io_error_text(&err.to_string(), lang).to_owned()
}

/// Acquires the password from the configured source directly into page-isolated, `VirtualLock`-ed
/// [`LockedBytes`], scrubbing all intermediate fixed-capacity buffers immediately without heap
/// reallocations.
///
/// # Errors
/// Returns [`PasswordError::Cancelled`] if `cancel` is triggered before or during password entry,
/// or [`PasswordError::Message`] if reading fails, password input exceeds the safety bound,
/// UTF-8/UTF-16 validation fails, or interactive confirmation does not match.
pub fn acquire_password(
    source: &PasswordSource,
    confirm: bool,
    cancel: &AtomicBool,
) -> Result<LockedBytes, PasswordError> {
    if cancel.load(Ordering::Acquire) {
        return Err(PasswordError::Cancelled);
    }
    let res = match source {
        PasswordSource::InteractivePrompt => read_interactive_password(confirm, cancel),
        PasswordSource::Stdin => read_password_from_reader(
            StdinSweepingReader {
                inner: io::stdin().lock(),
                cancel,
            },
            PwSourceKind::Stdin,
            cancel,
        ),
        PasswordSource::File(path) => read_password_from_file(path, cancel),
        PasswordSource::EnvVar(var_name) => read_password_from_env(var_name),
    };
    // KB-14I-01 / CRT6-H1: Harden any late-spawning Windows `LdrpThreadPool`
    // (`THREAD_CREATE_FLAGS_SKIP_THREAD_ATTACH`) worker thread immediately after password
    // acquisition before KDF or cryptographic work begins.
    let _ = sweep_process_threads_dacl();
    res
}

fn open_regular_read_no_follow(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Win32 `FILE_FLAG_OPEN_REPARSE_POINT`: prevents `CreateFileW` from silently traversing
        // a TOCTOU-swapped leaf symlink/reparse point (`KB-09-R6-02`).
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    }
    #[cfg(not(windows))]
    {
        OpenOptions::new().read(true).open(path)
    }
}

fn read_password_from_file(path: &Path, cancel: &AtomicBool) -> Result<LockedBytes, PasswordError> {
    let lang = i18n_cli::cli_lang();
    let path_str = path.display().to_string();
    validate_path_ancestors_no_symlinks(path).map_err(|e| {
        let reason = i18n_cli::format_crypto_error_body(&e, lang);
        PasswordError::Message(i18n_cli::pw_err_file_ancestor_symlink(
            &path_str, &reason, lang,
        ))
    })?;
    let meta = fs::symlink_metadata(path).map_err(|e| {
        PasswordError::Message(i18n_cli::pw_err_file_inspect(
            &path_str,
            &format_io_err_for_cli(&e, lang),
            lang,
        ))
    })?;
    if is_reparse_or_symlink(&meta) {
        return Err(PasswordError::Message(i18n_cli::pw_err_file_symlink(
            &path_str, lang,
        )));
    }
    if !meta.is_file() {
        return Err(PasswordError::Message(i18n_cli::pw_err_file_not_regular(
            &path_str, lang,
        )));
    }
    if meta.len() > MAX_PASSWORD_BYTES as u64 {
        return Err(PasswordError::Message(i18n_cli::pw_err_file_too_large(
            MAX_PASSWORD_BYTES,
            lang,
        )));
    }

    let file = open_regular_read_no_follow(path).map_err(|e| {
        PasswordError::Message(i18n_cli::pw_err_file_open(
            &path_str,
            &format_io_err_for_cli(&e, lang),
            lang,
        ))
    })?;
    let fmeta = file.metadata().map_err(|e| {
        PasswordError::Message(i18n_cli::pw_err_file_inspect_opened(
            &path_str,
            &format_io_err_for_cli(&e, lang),
            lang,
        ))
    })?;
    if is_reparse_or_symlink(&fmeta) {
        return Err(PasswordError::Message(i18n_cli::pw_err_file_symlink(
            &path_str, lang,
        )));
    }
    if !fmeta.is_file() {
        return Err(PasswordError::Message(i18n_cli::pw_err_file_not_regular(
            &path_str, lang,
        )));
    }
    if fmeta.len() > MAX_PASSWORD_BYTES as u64 {
        return Err(PasswordError::Message(i18n_cli::pw_err_file_too_large(
            MAX_PASSWORD_BYTES,
            lang,
        )));
    }
    read_password_from_reader(file, PwSourceKind::PasswordFile, cancel)
}

#[cfg(windows)]
fn read_password_from_env(var_name: &str) -> Result<LockedBytes, PasswordError> {
    use windows_sys::Win32::Foundation::{GetLastError, SetLastError, ERROR_ENVVAR_NOT_FOUND};
    use windows_sys::Win32::System::Environment::GetEnvironmentVariableW;

    let lang = i18n_cli::cli_lang();
    if var_name.is_empty() || var_name.contains('\0') {
        return Err(PasswordError::Message(
            i18n_cli::pw_err_env_invalid_name(lang).to_owned(),
        ));
    }

    let mut name_wide: Vec<u16> = var_name.encode_utf16().collect();
    name_wide.push(0);

    // Pre-allocate fixed-capacity buffer (+1 for NUL terminator) so zero heap reallocations occur
    // and zero unzeroized `OsString`/`String` intermediates are created (`KB-02-02`).
    let mut wide_buf = Zeroizing::new(vec![0u16; MAX_WIDE_UNITS + 1]);
    let cap_u32 = u32::try_from(wide_buf.len()).unwrap_or(u32::MAX);

    // SAFETY: `SetLastError` clears the calling thread's error slot before `GetEnvironmentVariableW`.
    // `name_wide` is NUL-terminated UTF-16 and `wide_buf` has `cap_u32` writable `u16` elements.
    let (written, last_err) = unsafe {
        SetLastError(0);
        let n = GetEnvironmentVariableW(name_wide.as_ptr(), wide_buf.as_mut_ptr(), cap_u32);
        let err = GetLastError();
        (n, err)
    };

    if written == 0 {
        if last_err == ERROR_ENVVAR_NOT_FOUND {
            return Err(PasswordError::Message(i18n_cli::pw_err_env_not_set(
                var_name, lang,
            )));
        }
        if last_err != 0 {
            let os_err = i32::try_from(last_err).map_or_else(
                |_| io::Error::other("Win32 error"),
                io::Error::from_raw_os_error,
            );
            return Err(PasswordError::Message(i18n_cli::pw_err_env_read_failed(
                var_name,
                &format_io_err_for_cli(&os_err, lang),
                lang,
            )));
        }
        return LockedBytes::from_utf8_bytes(b"")
            .map_err(|e| PasswordError::Message(i18n_cli::pw_err_invalid_password(&e, lang)));
    }

    if written >= cap_u32 {
        return Err(PasswordError::Message(i18n_cli::pw_err_env_too_large(
            var_name,
            MAX_PASSWORD_BYTES,
            lang,
        )));
    }

    let count = usize::try_from(written).unwrap_or(0);
    let Some(units) = wide_buf.get(..count) else {
        return Err(PasswordError::Message(
            i18n_cli::pw_err_env_len_overflow(lang).to_owned(),
        ));
    };
    decode_utf16_into_locked(units, PwSourceKind::EnvVar)
}

#[cfg(not(windows))]
fn read_password_from_env(var_name: &str) -> Result<LockedBytes, PasswordError> {
    let lang = i18n_cli::cli_lang();
    let raw = Zeroizing::new(
        std::env::var(var_name)
            .map_err(|_| PasswordError::Message(i18n_cli::pw_err_env_not_set(var_name, lang)))?,
    );
    if raw.len() > MAX_PASSWORD_BYTES {
        return Err(PasswordError::Message(i18n_cli::pw_err_env_too_large(
            var_name,
            MAX_PASSWORD_BYTES,
            lang,
        )));
    }
    LockedBytes::from_utf8_bytes(raw.as_bytes())
        .map_err(|e| PasswordError::Message(i18n_cli::pw_err_invalid_password(&e, lang)))
}

fn read_password_from_reader<R: Read>(
    mut reader: R,
    source_kind: PwSourceKind,
    cancel: &AtomicBool,
) -> Result<LockedBytes, PasswordError> {
    let lang = i18n_cli::cli_lang();
    // Fixed-size pre-allocated buffer (`MAX_PASSWORD_BYTES + 1` to detect overflow by 1 byte)
    // guarantees ZERO heap reallocations and deterministic zeroization of all bytes on drop.
    let mut buf = Zeroizing::new(vec![0u8; MAX_PASSWORD_BYTES + 1]);
    let mut len = 0usize;

    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(PasswordError::Cancelled);
        }
        let Some(dst) = buf.get_mut(len..) else {
            return Err(PasswordError::Message(i18n_cli::pw_err_source_too_large(
                source_kind,
                MAX_PASSWORD_BYTES,
                lang,
            )));
        };
        if dst.is_empty() {
            return Err(PasswordError::Message(i18n_cli::pw_err_source_too_large(
                source_kind,
                MAX_PASSWORD_BYTES,
                lang,
            )));
        }

        let n = match reader.read(dst) {
            Ok(n) => n,
            Err(e) => {
                if cancel.load(Ordering::Acquire)
                    || e.kind() == io::ErrorKind::Interrupted
                    || e.raw_os_error() == Some(995)
                {
                    return Err(PasswordError::Cancelled);
                }
                return Err(PasswordError::Message(i18n_cli::pw_err_source_read_failed(
                    source_kind,
                    &format_io_err_for_cli(&e, lang),
                    lang,
                )));
            }
        };
        if cancel.load(Ordering::Acquire) {
            return Err(PasswordError::Cancelled);
        }
        if n == 0 {
            break;
        }
        len = len.saturating_add(n);
        if len > MAX_PASSWORD_BYTES {
            return Err(PasswordError::Message(i18n_cli::pw_err_source_too_large(
                source_kind,
                MAX_PASSWORD_BYTES,
                lang,
            )));
        }
    }

    if len > 0 && buf.get(len - 1).copied() == Some(b'\n') {
        len -= 1;
        if len > 0 && buf.get(len - 1).copied() == Some(b'\r') {
            len -= 1;
        }
    }

    let Some(slice) = buf.get(..len) else {
        return Err(PasswordError::Message(
            i18n_cli::pw_err_buffer_bounds(lang).to_owned(),
        ));
    };
    LockedBytes::from_utf8_bytes(slice)
        .map_err(|e| PasswordError::Message(i18n_cli::pw_err_invalid_password(&e, lang)))
}

#[cfg(any(windows, test))]
fn decode_utf16_into_locked(
    units: &[u16],
    source_kind: PwSourceKind,
) -> Result<LockedBytes, PasswordError> {
    let lang = i18n_cli::cli_lang();
    // Fixed-size pre-allocated UTF-8 staging buffer eliminates `String::from_utf16` reallocations
    // (`0 -> 8 -> 16 -> 32 -> ...`) and guarantees deterministic zeroization of every byte.
    let mut utf8_buf = Zeroizing::new(vec![0u8; MAX_PASSWORD_BYTES]);
    let mut out_len = 0usize;

    for decoded in char::decode_utf16(units.iter().copied()) {
        let ch = decoded.map_err(|_| {
            PasswordError::Message(i18n_cli::pw_err_invalid_utf16(source_kind, lang))
        })?;
        let ch_len = ch.len_utf8();
        let Some(next_len) = out_len.checked_add(ch_len) else {
            return Err(PasswordError::Message(i18n_cli::pw_err_source_too_large(
                source_kind,
                MAX_PASSWORD_BYTES,
                lang,
            )));
        };
        if next_len > MAX_PASSWORD_BYTES {
            return Err(PasswordError::Message(i18n_cli::pw_err_source_too_large(
                source_kind,
                MAX_PASSWORD_BYTES,
                lang,
            )));
        }
        let Some(dst) = utf8_buf.get_mut(out_len..next_len) else {
            return Err(PasswordError::Message(
                i18n_cli::pw_err_buffer_bounds(lang).to_owned(),
            ));
        };
        let _ = ch.encode_utf8(dst);
        out_len = next_len;
    }

    let Some(slice) = utf8_buf.get(..out_len) else {
        return Err(PasswordError::Message(
            i18n_cli::pw_err_buffer_bounds(lang).to_owned(),
        ));
    };
    LockedBytes::from_utf8_bytes(slice)
        .map_err(|e| PasswordError::Message(i18n_cli::pw_err_invalid_password(&e, lang)))
}

#[cfg(any(windows, test))]
fn read_wide_line_loop<F>(
    cancel: &AtomicBool,
    mut read_chunk: F,
) -> Result<LockedBytes, PasswordError>
where
    F: FnMut(&mut [u16]) -> Result<usize, PasswordError>,
{
    let lang = i18n_cli::cli_lang();
    let mut wide_buf = Zeroizing::new(vec![0u16; MAX_WIDE_UNITS]);
    let mut wide_len = 0usize;
    let mut chunk = Zeroizing::new([0u16; CONSOLE_CHUNK_UNITS]);
    let mut pending_lf = false;

    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(PasswordError::Cancelled);
        }

        let target_slice = if pending_lf {
            let Some(one) = chunk.get_mut(..1) else {
                break;
            };
            one
        } else {
            chunk.as_mut_slice()
        };

        let count = read_chunk(target_slice)?;
        if cancel.load(Ordering::Acquire) {
            return Err(PasswordError::Cancelled);
        }
        if count == 0 {
            break;
        }
        let effective_count = count.min(if pending_lf { 1 } else { CONSOLE_CHUNK_UNITS });

        if pending_lf {
            // Drained the `\n` following a `\r` that landed on chunk index 127 (`KB-02-06`).
            break;
        }

        let Some(slice) = chunk.get(..effective_count) else {
            break;
        };
        let term_pos = slice.iter().position(|&u| u == 0x000D || u == 0x000A);
        let content_len = term_pos.unwrap_or(effective_count);

        let Some(next_len) = wide_len.checked_add(content_len) else {
            return Err(PasswordError::Message(
                i18n_cli::pw_err_interactive_too_large(lang).to_owned(),
            ));
        };
        if next_len > MAX_WIDE_UNITS {
            return Err(PasswordError::Message(
                i18n_cli::pw_err_interactive_too_large(lang).to_owned(),
            ));
        }

        if let (Some(src), Some(dst)) = (
            slice.get(..content_len),
            wide_buf.get_mut(wide_len..next_len),
        ) {
            dst.copy_from_slice(src);
            wide_len = next_len;
        }

        if let Some(pos) = term_pos {
            // If `\r` landed at the very last slot of a full 128-unit chunk, do NOT break yet:
            // read 1 more code unit to consume the trailing `\n` from the console queue so it
            // does not corrupt the subsequent confirmation prompt (`KB-02-06`).
            let split_crlf = pos + 1 == CONSOLE_CHUNK_UNITS
                && effective_count == CONSOLE_CHUNK_UNITS
                && slice.get(pos).copied() == Some(0x000D);
            if split_crlf {
                pending_lf = true;
                continue;
            }
            break;
        }
    }

    if cancel.load(Ordering::Acquire) {
        return Err(PasswordError::Cancelled);
    }

    let Some(units) = wide_buf.get(..wide_len) else {
        return Err(PasswordError::Message(
            i18n_cli::pw_err_buffer_bounds(lang).to_owned(),
        ));
    };
    let locked = decode_utf16_into_locked(units, PwSourceKind::Console)?;
    chunk.zeroize();
    wide_buf.zeroize();
    Ok(locked)
}

fn read_interactive_password(
    confirm: bool,
    cancel: &AtomicBool,
) -> Result<LockedBytes, PasswordError> {
    let lang = crate::i18n_cli::cli_lang();
    let first = prompt_hidden_line(crate::i18n_cli::prompt_enter_password(lang), cancel)?;
    if cancel.load(Ordering::Acquire) {
        return Err(PasswordError::Cancelled);
    }
    if !confirm {
        return Ok(first);
    }
    let second = prompt_hidden_line(crate::i18n_cli::prompt_confirm_password(lang), cancel)?;
    if cancel.load(Ordering::Acquire) {
        return Err(PasswordError::Cancelled);
    }
    let same_len = first.len() == second.len();
    let equal = same_len && bool::from(first.as_bytes().ct_eq(second.as_bytes()));
    if !equal {
        return Err(PasswordError::Message(
            crate::i18n_cli::err_passwords_mismatch(lang).to_owned(),
        ));
    }
    Ok(first)
}

#[cfg(windows)]
fn prompt_hidden_line(prompt: &str, cancel: &AtomicBool) -> Result<LockedBytes, PasswordError> {
    use windows_sys::Win32::Foundation::{
        GetLastError, SetLastError, ERROR_OPERATION_ABORTED, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, ReadConsoleW, SetConsoleMode, CONSOLE_MODE,
        ENABLE_ECHO_INPUT, STD_INPUT_HANDLE,
    };

    struct ConsoleModeGuard {
        handle: HANDLE,
        original_mode: CONSOLE_MODE,
    }

    impl Drop for ConsoleModeGuard {
        fn drop(&mut self) {
            // SAFETY: `handle` is the valid standard input console handle captured from
            // `GetStdHandle`, and `original_mode` is the exact console mode read by
            // `GetConsoleMode`. Restoring in `Drop` guarantees echo is re-enabled on error/cancel.
            let _ = unsafe { SetConsoleMode(self.handle, self.original_mode) };
        }
    }

    if cancel.load(Ordering::Acquire) {
        return Err(PasswordError::Cancelled);
    }

    let lang = i18n_cli::cli_lang();
    // SAFETY: `STD_INPUT_HANDLE` is a standard Win32 constant; return value is checked immediately.
    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(PasswordError::Message(
            i18n_cli::pw_err_no_console_handle(lang).to_owned(),
        ));
    }

    let mut original_mode: CONSOLE_MODE = 0;
    // SAFETY: `handle` is valid and `original_mode` points to writable stack storage.
    let mode_ok = unsafe { GetConsoleMode(handle, &raw mut original_mode) };
    if mode_ok == 0 {
        return Err(PasswordError::Message(
            i18n_cli::pw_err_stdin_not_console(lang).to_owned(),
        ));
    }

    let mut stderr = io::stderr().lock();
    stderr
        .write_all(prompt.as_bytes())
        .and_then(|()| stderr.flush())
        .map_err(|e| {
            PasswordError::Message(i18n_cli::pw_err_prompt_display_failed(
                &format_io_err_for_cli(&e, lang),
                lang,
            ))
        })?;
    drop(stderr);

    let hidden_mode = original_mode & !ENABLE_ECHO_INPUT;
    // SAFETY: `handle` is a verified console input handle.
    let set_ok = unsafe { SetConsoleMode(handle, hidden_mode) };
    if set_ok == 0 {
        let os_e = io::Error::last_os_error();
        return Err(PasswordError::Message(
            i18n_cli::pw_err_echo_disable_failed(&format_io_err_for_cli(&os_e, lang), lang),
        ));
    }
    let mode_guard = ConsoleModeGuard {
        handle,
        original_mode,
    };

    let result = read_wide_line_loop(cancel, |dst| {
        wait_console_input_while_sweeping(handle, cancel)?;
        let mut chars_read: u32 = 0;
        let to_read = u32::try_from(dst.len()).unwrap_or(1);
        // SAFETY: `dst` holds `to_read` writable `u16` code units and `chars_read` is valid.
        let (ok, last_err) = unsafe {
            SetLastError(0);
            let res = ReadConsoleW(
                handle,
                dst.as_mut_ptr().cast(),
                to_read,
                &raw mut chars_read,
                core::ptr::null(),
            );
            let err = GetLastError();
            (res, err)
        };

        if cancel.load(Ordering::Acquire) || last_err == ERROR_OPERATION_ABORTED {
            return Err(PasswordError::Cancelled);
        }
        if ok == 0 {
            let os_err = i32::try_from(last_err).map_or_else(
                |_| io::Error::other("Win32 error"),
                io::Error::from_raw_os_error,
            );
            return Err(PasswordError::Message(i18n_cli::pw_err_source_read_failed(
                PwSourceKind::Console,
                &format_io_err_for_cli(&os_err, lang),
                lang,
            )));
        }
        Ok(usize::try_from(chars_read).unwrap_or(0))
    });

    drop(mode_guard);
    let _ = writeln!(io::stderr());
    result
}

#[cfg(not(windows))]
fn prompt_hidden_line(_prompt: &str, _cancel: &AtomicBool) -> Result<LockedBytes, PasswordError> {
    Err(PasswordError::Message(
        i18n_cli::pw_err_interactive_windows_only(i18n_cli::cli_lang()).to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ShortChunkReader<'a> {
        data: &'a [u8],
        pos: usize,
        step: usize,
    }

    impl Read for ShortChunkReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            let take = buf.len().min(self.step).min(self.data.len() - self.pos);
            buf[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
            self.pos += take;
            Ok(take)
        }
    }

    #[test]
    fn reader_handles_short_chunks_crlf_unicode_and_max_limit() {
        let cancel = AtomicBool::new(false);
        let payload = "Пароль-🔐-Chunked-2026!\r\n";
        let reader = ShortChunkReader {
            data: payload.as_bytes(),
            pos: 0,
            step: 3,
        };
        let locked =
            read_password_from_reader(reader, PwSourceKind::Stdin, &cancel).expect("read chunked");
        assert_eq!(locked.as_bytes(), "Пароль-🔐-Chunked-2026!".as_bytes());
        #[cfg(windows)]
        assert!(locked.is_locked());

        // Exact MAX_PASSWORD_BYTES succeeds without reallocation.
        let exact = vec![b'X'; MAX_PASSWORD_BYTES];
        let locked_exact =
            read_password_from_reader(exact.as_slice(), PwSourceKind::PasswordFile, &cancel)
                .expect("exact limit");
        assert_eq!(locked_exact.len(), MAX_PASSWORD_BYTES);

        // MAX_PASSWORD_BYTES + 1 is rejected cleanly.
        let too_big = vec![b'Y'; MAX_PASSWORD_BYTES + 1];
        let err =
            read_password_from_reader(too_big.as_slice(), PwSourceKind::PasswordFile, &cancel)
                .expect_err("must reject > MAX_PASSWORD_BYTES");
        assert!(matches!(err, PasswordError::Message(_)), "got {err:?}");

        // Pre-set cancel returns Cancelled immediately.
        let cancelled = AtomicBool::new(true);
        let err =
            read_password_from_reader(b"secret\n".as_slice(), PwSourceKind::Stdin, &cancelled)
                .expect_err("cancelled reader must fail");
        assert_eq!(err, PasswordError::Cancelled);
    }

    #[test]
    fn utf16_decoder_handles_emoji_cyrillic_bad_surrogates_and_limit() {
        let text = "Секрет-🔐🚀-UTF16-✓";
        let units: Vec<u16> = text.encode_utf16().collect();
        let locked = decode_utf16_into_locked(&units, PwSourceKind::EnvVar).expect("valid UTF-16");
        assert_eq!(locked.as_bytes(), text.as_bytes());

        // Lone high surrogate must be rejected.
        let bad = [0x0041u16, 0xD800u16, 0x0042u16];
        let err = decode_utf16_into_locked(&bad, PwSourceKind::EnvVar)
            .expect_err("lone surrogate must be rejected");
        assert!(
            matches!(err, PasswordError::Message(ref m) if m.contains("UTF-16")),
            "got {err:?}"
        );

        // UTF-8 expansion exceeding MAX_PASSWORD_BYTES (e.g., 3-byte Cyrillic/symbol chars).
        let huge_units = vec![0x2713u16; (MAX_PASSWORD_BYTES / 3) + 1];
        let err = decode_utf16_into_locked(&huge_units, PwSourceKind::EnvVar)
            .expect_err("expanded UTF-8 > MAX_PASSWORD_BYTES must fail");
        assert!(matches!(err, PasswordError::Message(_)), "got {err:?}");
    }

    #[test]
    fn wide_line_loop_drains_split_crlf_at_chunk_boundary_and_honors_cancel() {
        let cancel = AtomicBool::new(false);
        // Simulate 127 ASCII chars + "\r\n" followed by a second line "confirm\r\n" in the queue.
        let mut queue: Vec<u16> = vec![u16::from(b'A'); CONSOLE_CHUNK_UNITS - 1];
        queue.push(0x000D);
        queue.push(0x000A);
        let second_line: Vec<u16> = "confirm\r\n".encode_utf16().collect();
        queue.extend_from_slice(&second_line);

        let mut cursor = 0usize;
        let first = read_wide_line_loop(&cancel, |dst| {
            let take = dst.len().min(queue.len() - cursor);
            dst[..take].copy_from_slice(&queue[cursor..cursor + take]);
            cursor += take;
            Ok(take)
        })
        .expect("read boundary line");
        assert_eq!(first.len(), CONSOLE_CHUNK_UNITS - 1);
        assert!(first.as_bytes().iter().all(|&b| b == b'A'));

        // Next call must see "confirm" cleanly — NO stray '\n' left behind!
        let second = read_wide_line_loop(&cancel, |dst| {
            let take = dst.len().min(queue.len() - cursor);
            dst[..take].copy_from_slice(&queue[cursor..cursor + take]);
            cursor += take;
            Ok(take)
        })
        .expect("read second line");
        assert_eq!(second.as_bytes(), b"confirm");

        // Ctrl+C during ReadConsoleW sets cancel flag and returns chars_read == 0 -> Cancelled!
        let ctrl_c = AtomicBool::new(false);
        let err = read_wide_line_loop(&ctrl_c, |_dst| {
            ctrl_c.store(true, Ordering::SeqCst);
            Ok(0)
        })
        .expect_err("Ctrl+C returning 0 chars must map to Cancelled");
        assert_eq!(err, PasswordError::Cancelled);
    }

    #[cfg(windows)]
    #[test]
    fn env_password_reads_unicode_via_get_environment_variable_w() {
        let var = "PCCRYPTOR_UNIT_ENV_KB0202";
        let secret = "Env-Пароль-🔐-2026";
        // SAFETY: Unique test-only environment variable name in single-threaded test scope.
        unsafe {
            std::env::set_var(var, secret);
        }
        let locked = read_password_from_env(var).expect("read env var");
        assert_eq!(locked.as_bytes(), secret.as_bytes());
        assert!(locked.is_locked());

        // SAFETY: Removes the unique test-only environment variable created above.
        unsafe {
            std::env::remove_var(var);
        }
        let err = read_password_from_env(var).expect_err("missing env var must fail");
        assert!(matches!(err, PasswordError::Message(_)), "got {err:?}");
    }

    #[test]
    fn ext34_stdin_error_operation_aborted_995_maps_to_cancelled() {
        struct AbortedReader;
        impl std::io::Read for AbortedReader {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from_raw_os_error(995))
            }
        }
        impl std::io::BufRead for AbortedReader {
            fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
                Err(std::io::Error::from_raw_os_error(995))
            }
            fn consume(&mut self, _amt: usize) {}
        }

        let cancel = AtomicBool::new(false);
        let err = read_password_from_reader(AbortedReader, PwSourceKind::Stdin, &cancel)
            .expect_err("ERROR_OPERATION_ABORTED (995) must map to Cancelled");
        assert_eq!(err, PasswordError::Cancelled);
    }
}
