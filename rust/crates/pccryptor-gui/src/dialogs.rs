use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{HWND, MAX_PATH};
use windows_sys::Win32::System::Com::{
    CoInitializeEx, CoTaskMemFree, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OFN_ALLOWMULTISELECT, OFN_DONTADDTORECENT, OFN_EXPLORER,
    OFN_FILEMUSTEXIST, OFN_HIDEREADONLY, OFN_NOCHANGEDIR, OFN_NODEREFERENCELINKS,
    OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Shell::{
    DragFinish, DragQueryFileW, SHBrowseForFolderW, SHGetPathFromIDListW, BIF_NEWDIALOGSTYLE,
    BIF_RETURNONLYFSDIRS, BROWSEINFOW, HDROP,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    MessageBoxW, IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_YESNO,
};
use zeroize::{Zeroize, Zeroizing};

const MAX_DIALOG_PATH_UNITS: usize = 32_768;

/// Mandatory zero-trace common-dialog flags: always sets `OFN_DONTADDTORECENT` (`KB-07-03`)
/// and `OFN_NODEREFERENCELINKS` (`CRT-32`) so Windows Shell Recent Documents never record vault
/// paths and `.lnk` shortcuts are never silently dereferenced into symlink targets.
pub(crate) const OPEN_FILE_DIALOG_FLAGS: u32 = OFN_FILEMUSTEXIST
    | OFN_PATHMUSTEXIST
    | OFN_HIDEREADONLY
    | OFN_NOCHANGEDIR
    | OFN_DONTADDTORECENT
    | OFN_NODEREFERENCELINKS;

/// Mandatory zero-trace multi-file picker flags (`KB-07-03`, `CRT-32`).
pub(crate) const OPEN_MULTI_FILE_DIALOG_FLAGS: u32 =
    OPEN_FILE_DIALOG_FLAGS | OFN_ALLOWMULTISELECT | OFN_EXPLORER;

/// Mandatory zero-trace save-file dialog flags (`KB-07-03`, `CRT-32`).
pub(crate) const SAVE_FILE_DIALOG_FLAGS: u32 = OFN_PATHMUSTEXIST
    | OFN_HIDEREADONLY
    | OFN_NOCHANGEDIR
    | OFN_DONTADDTORECENT
    | OFN_NODEREFERENCELINKS;

/// Encodes a Rust `&str` as a NUL-terminated UTF-16 vector for Win32 APIs.
#[must_use]
pub fn to_wide_null(text: &str) -> Vec<u16> {
    let mut out: Vec<u16> = text.encode_utf16().collect();
    out.push(0);
    out
}

/// Encodes a `Path` as a NUL-terminated UTF-16 vector for Win32 APIs.
#[must_use]
pub fn path_to_wide_null(path: &Path) -> Vec<u16> {
    let mut out: Vec<u16> = path.as_os_str().encode_wide().collect();
    out.push(0);
    out
}

/// Converts a NUL-terminated UTF-16 buffer into a `PathBuf`.
#[must_use]
pub fn wide_buf_to_path(buf: &[u16]) -> PathBuf {
    let len = buf.iter().position(|&u| u == 0).unwrap_or(buf.len());
    let slice = buf.get(..len).unwrap_or(&[]);
    PathBuf::from(OsString::from_wide(slice))
}

struct ComApartmentGuard {
    needs_uninit: bool,
}

impl ComApartmentGuard {
    fn init() -> Self {
        let flags = (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE).cast_unsigned();
        // SAFETY: Initializes COM STA on the UI thread for shell folder dialogs.
        let hr = unsafe { CoInitializeEx(ptr::null(), flags) };
        // S_OK (0) or S_FALSE (1) both require a matching CoUninitialize.
        Self {
            needs_uninit: hr == 0 || hr == 1,
        }
    }
}

impl Drop for ComApartmentGuard {
    fn drop(&mut self) {
        if self.needs_uninit {
            // SAFETY: Matches the successful `CoInitializeEx` call above.
            unsafe {
                CoUninitialize();
            }
        }
    }
}

/// Opens a standard Windows file picker dialog for selecting a single source file.
#[must_use]
pub(crate) fn pick_open_file(owner: HWND, title: &str) -> Option<PathBuf> {
    let title_w = to_wide_null(title);
    let filter_w = crate::i18n_gui::all_files_dialog_filter_w(crate::i18n_gui::active_lang());
    let mut file_buf = Zeroizing::new(vec![0u16; MAX_DIALOG_PATH_UNITS]);

    let mut ofn = empty_open_filename(
        owner,
        title_w.as_ptr(),
        filter_w.as_ptr(),
        file_buf.as_mut_slice(),
    );
    ofn.Flags = OPEN_FILE_DIALOG_FLAGS;

    // SAFETY: All pointers in `ofn` remain valid for the duration of the modal dialog call.
    let ok = unsafe { GetOpenFileNameW(ptr::from_mut(&mut ofn)) } != 0;
    // KB-14I-01: Harden any `LdrpThreadPool` (`SKIP_THREAD_ATTACH`) workers spawned by Shell/COM DLLs.
    let _ = pccryptor_core::sweep_process_threads_dacl();
    let out = if ok {
        let path = wide_buf_to_path(&file_buf);
        if path.as_os_str().is_empty() {
            None
        } else {
            Some(path)
        }
    } else {
        None
    };
    file_buf.zeroize();
    out
}

/// Opens a standard Windows file picker dialog allowing multi-file selection (`BLK-07C`).
#[must_use]
pub(crate) fn pick_open_files(owner: HWND, title: &str) -> Vec<PathBuf> {
    let title_w = to_wide_null(title);
    let filter_w = crate::i18n_gui::all_files_dialog_filter_w(crate::i18n_gui::active_lang());
    let mut file_buf = Zeroizing::new(vec![0u16; MAX_DIALOG_PATH_UNITS * 2]);

    let mut ofn = empty_open_filename(
        owner,
        title_w.as_ptr(),
        filter_w.as_ptr(),
        file_buf.as_mut_slice(),
    );
    ofn.Flags = OPEN_MULTI_FILE_DIALOG_FLAGS;

    // SAFETY: All pointers in `ofn` remain valid for the duration of the modal dialog call.
    let ok = unsafe { GetOpenFileNameW(ptr::from_mut(&mut ofn)) } != 0;
    // KB-14I-01: Harden any `LdrpThreadPool` (`SKIP_THREAD_ATTACH`) workers spawned by Shell/COM DLLs.
    let _ = pccryptor_core::sweep_process_threads_dacl();
    let out = if ok {
        parse_multi_open_wide_buf(&file_buf)
    } else {
        Vec::new()
    };
    file_buf.zeroize();
    out
}

fn parse_multi_open_wide_buf(buf: &[u16]) -> Vec<PathBuf> {
    let mut parts: Vec<OsString> = Vec::new();
    let mut start = 0usize;
    for (idx, &unit) in buf.iter().enumerate() {
        if unit == 0 {
            if idx == start {
                break;
            }
            if let Some(slice) = buf.get(start..idx) {
                parts.push(OsString::from_wide(slice));
            }
            start = idx + 1;
        }
    }
    match parts.as_slice() {
        [] => Vec::new(),
        [single] => vec![PathBuf::from(single)],
        [dir, rest @ ..] => {
            let base = PathBuf::from(dir);
            rest.iter().map(|name| base.join(name)).collect()
        }
    }
}

/// Opens a standard Windows save-file dialog pre-populated with `suggested`.
#[must_use]
pub(crate) fn pick_save_file(owner: HWND, title: &str, suggested: &Path) -> Option<PathBuf> {
    let title_w = to_wide_null(title);
    let filter_w = crate::i18n_gui::all_files_dialog_filter_w(crate::i18n_gui::active_lang());
    let mut file_buf = Zeroizing::new(vec![0u16; MAX_DIALOG_PATH_UNITS]);

    let mut initial_dir_w = Zeroizing::new(Vec::new());
    if let Some(parent) = suggested.parent() {
        if !parent.as_os_str().is_empty() && parent.exists() {
            *initial_dir_w = path_to_wide_null(parent);
        }
    }
    if let Some(name) = suggested.file_name() {
        let mut encoded = Zeroizing::new(name.encode_wide().collect::<Vec<u16>>());
        let copy_len = encoded.len().min(MAX_DIALOG_PATH_UNITS.saturating_sub(1));
        if let (Some(dst), Some(src)) = (file_buf.get_mut(..copy_len), encoded.get(..copy_len)) {
            dst.copy_from_slice(src);
        }
        encoded.zeroize();
    }

    let mut ofn = empty_open_filename(
        owner,
        title_w.as_ptr(),
        filter_w.as_ptr(),
        file_buf.as_mut_slice(),
    );
    ofn.Flags = SAVE_FILE_DIALOG_FLAGS;
    if !initial_dir_w.is_empty() {
        ofn.lpstrInitialDir = initial_dir_w.as_ptr();
    }

    // SAFETY: All pointers in `ofn` remain valid for the duration of `GetSaveFileNameW`.
    let ok = unsafe { GetSaveFileNameW(ptr::from_mut(&mut ofn)) } != 0;
    // KB-14I-01: Harden any `LdrpThreadPool` (`SKIP_THREAD_ATTACH`) workers spawned by Shell/COM DLLs.
    let _ = pccryptor_core::sweep_process_threads_dacl();
    let out = if ok {
        let path = wide_buf_to_path(&file_buf);
        if path.as_os_str().is_empty() {
            None
        } else {
            Some(path)
        }
    } else {
        None
    };
    file_buf.zeroize();
    initial_dir_w.zeroize();
    out
}

/// Opens a Windows shell folder picker dialog.
#[must_use]
pub(crate) fn pick_folder(owner: HWND, title: &str) -> Option<PathBuf> {
    let _com = ComApartmentGuard::init();
    let title_w = to_wide_null(title);
    let mut display_name = Zeroizing::new([0u16; MAX_PATH as usize]);

    let mut bi = BROWSEINFOW {
        hwndOwner: owner,
        pidlRoot: ptr::null_mut(),
        pszDisplayName: display_name.as_mut_ptr(),
        lpszTitle: title_w.as_ptr(),
        ulFlags: BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE,
        lpfn: None,
        lParam: 0,
        iImage: 0,
    };

    // SAFETY: `bi` buffers live for the duration of `SHBrowseForFolderW`; non-null PIDL is freed
    // unconditionally via `CoTaskMemFree`.
    let out = unsafe {
        let pidl = SHBrowseForFolderW(ptr::from_mut(&mut bi));
        let _ = pccryptor_core::sweep_process_threads_dacl();
        if pidl.is_null() {
            None
        } else {
            let mut path_buf = Zeroizing::new(vec![0u16; MAX_DIALOG_PATH_UNITS]);
            let ok = SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr()) != 0;
            CoTaskMemFree(pidl.cast());
            let res = if ok {
                let path = wide_buf_to_path(&path_buf);
                if path.as_os_str().is_empty() {
                    None
                } else {
                    Some(path)
                }
            } else {
                None
            };
            path_buf.zeroize();
            res
        }
    };
    display_name.zeroize();
    out
}

/// Displays a Russian Yes/No warning confirmation dialog (defaulting to «Нет»).
#[must_use]
pub(crate) fn confirm_yes_no(owner: HWND, title: &str, message: &str) -> bool {
    let title_w = to_wide_null(title);
    let message_w = to_wide_null(message);
    // SAFETY: Both strings are valid NUL-terminated UTF-16 buffers.
    let res = unsafe {
        MessageBoxW(
            owner,
            message_w.as_ptr(),
            title_w.as_ptr(),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
        )
    };
    res == IDYES
}

/// Extracts all dropped paths from a Win32 `WM_DROPFILES` `HDROP` handle and always frees it.
#[must_use]
pub(crate) fn extract_dropped_paths(hdrop: HDROP) -> Vec<PathBuf> {
    struct DropGuard(HDROP);
    impl Drop for DropGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `hdrop` is released exactly once after processing `WM_DROPFILES`.
                unsafe {
                    DragFinish(self.0);
                }
            }
        }
    }

    let _guard = DropGuard(hdrop);
    if hdrop.is_null() {
        return Vec::new();
    }

    let mut out = Vec::new();
    // SAFETY: Querying file count and each dropped file path on a valid `HDROP`.
    unsafe {
        let count = DragQueryFileW(hdrop, u32::MAX, ptr::null_mut(), 0);
        for idx in 0..count {
            let needed = DragQueryFileW(hdrop, idx, ptr::null_mut(), 0);
            if needed == 0 {
                continue;
            }
            let Some(buf_len) = usize::try_from(needed).ok().and_then(|n| n.checked_add(1)) else {
                continue;
            };
            let mut buf = Zeroizing::new(vec![0u16; buf_len]);
            let written = DragQueryFileW(
                hdrop,
                idx,
                buf.as_mut_ptr(),
                u32::try_from(buf.len()).unwrap_or(0),
            );
            if written > 0 {
                out.push(wide_buf_to_path(&buf));
            }
            buf.zeroize();
        }
    }
    out
}

/// Extracts the first dropped path from a Win32 `WM_DROPFILES` `HDROP` handle and always frees it.
#[must_use]
pub(crate) fn extract_dropped_path(hdrop: HDROP) -> Option<PathBuf> {
    extract_dropped_paths(hdrop).into_iter().next()
}

fn empty_open_filename(
    owner: HWND,
    title: *const u16,
    filter: *const u16,
    file_buf: &mut [u16],
) -> OPENFILENAMEW {
    OPENFILENAMEW {
        lStructSize: u32::try_from(core::mem::size_of::<OPENFILENAMEW>()).unwrap_or(152),
        hwndOwner: owner,
        hInstance: ptr::null_mut(),
        lpstrFilter: filter,
        lpstrCustomFilter: ptr::null_mut(),
        nMaxCustFilter: 0,
        nFilterIndex: 1,
        lpstrFile: file_buf.as_mut_ptr(),
        nMaxFile: u32::try_from(file_buf.len()).unwrap_or(260),
        lpstrFileTitle: ptr::null_mut(),
        nMaxFileTitle: 0,
        lpstrInitialDir: ptr::null(),
        lpstrTitle: title,
        Flags: 0,
        nFileOffset: 0,
        nFileExtension: 0,
        lpstrDefExt: ptr::null(),
        lCustData: 0,
        lpfnHook: None,
        lpTemplateName: ptr::null(),
        pvReserved: ptr::null_mut(),
        dwReserved: 0,
        FlagsEx: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_and_save_dialog_flags_enforce_dont_add_to_recent() {
        assert_ne!(
            OPEN_FILE_DIALOG_FLAGS & OFN_DONTADDTORECENT,
            0,
            "pick_open_file must set OFN_DONTADDTORECENT (KB-07-03)"
        );
        assert_ne!(
            OPEN_MULTI_FILE_DIALOG_FLAGS & OFN_DONTADDTORECENT,
            0,
            "pick_open_files must set OFN_DONTADDTORECENT (KB-07-03)"
        );
        assert_ne!(
            SAVE_FILE_DIALOG_FLAGS & OFN_DONTADDTORECENT,
            0,
            "pick_save_file must set OFN_DONTADDTORECENT (KB-07-03)"
        );
    }

    #[test]
    fn multi_open_wide_buf_parses_single_and_multi_selection_cleanly() {
        let single: Vec<u16> = "D:\\vault\\secret.tfs2\0\0".encode_utf16().collect();
        assert_eq!(
            parse_multi_open_wide_buf(&single),
            vec![PathBuf::from("D:\\vault\\secret.tfs2")]
        );
        let multi: Vec<u16> = "D:\\vault\0a.txt\0b.txt\0\0".encode_utf16().collect();
        assert_eq!(
            parse_multi_open_wide_buf(&multi),
            vec![
                PathBuf::from("D:\\vault\\a.txt"),
                PathBuf::from("D:\\vault\\b.txt"),
            ]
        );
    }
}
