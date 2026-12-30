use std::cmp::Ordering as CmpOrdering;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::hash::{Hash, Hasher};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use zeroize::{Zeroize, Zeroizing};

use crate::error::CryptoError;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Canonical NTFS `$UpCase`-compatible case-folding into `Zeroizing<String>` (`CRT7-M3`).
///
/// On Windows, delegates to `kernel32!LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE)`
/// which matches Windows `CompareStringOrdinal(..., TRUE)` and NTFS `$UpCase` 1-to-1 across all
/// BMP code points (correctly folding Greek Final Sigma `AΣ`/`Aσ` -> `AΣ`, `Οσ`/`ΟΣ` -> `ΟΣ`
/// where Rust `str::to_lowercase()` diverges into `aς` vs `aσ`). Falls back cleanly to Unicode
/// `.to_uppercase()` on non-Windows targets or error.
#[must_use]
pub fn ntfs_case_fold_zeroizing(path: &str) -> Zeroizing<String> {
    if path.is_empty() {
        return Zeroizing::new(String::new());
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn LCMapStringEx(
                lp_locale_name: *const u16,
                dw_map_flags: u32,
                lp_src_str: *const u16,
                cch_src: i32,
                lp_dest_str: *mut u16,
                cch_dest: i32,
                lp_version_information: *const core::ffi::c_void,
                lp_reserved: *const core::ffi::c_void,
                sort_handle: usize,
            ) -> i32;
        }
        const LOCALE_NAME_INVARIANT: [u16; 1] = [0];
        const LCMAP_UPPERCASE: u32 = 0x0000_0200;

        let src_w: Zeroizing<Vec<u16>> = Zeroizing::new(path.encode_utf16().collect());
        if let Ok(src_len) = i32::try_from(src_w.len()) {
            // SAFETY: Queries required UTF-16 length with invariant locale `""` and valid `src_w`.
            let needed = unsafe {
                LCMapStringEx(
                    LOCALE_NAME_INVARIANT.as_ptr(),
                    LCMAP_UPPERCASE,
                    src_w.as_ptr(),
                    src_len,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null(),
                    core::ptr::null(),
                    0,
                )
            };
            if let Ok(needed_usize) = usize::try_from(needed) {
                if needed_usize > 0 {
                    let mut out_w: Zeroizing<Vec<u16>> = Zeroizing::new(vec![0u16; needed_usize]);
                    // SAFETY: `out_w` has exact capacity `needed` UTF-16 units for `LCMapStringEx`.
                    let written = unsafe {
                        LCMapStringEx(
                            LOCALE_NAME_INVARIANT.as_ptr(),
                            LCMAP_UPPERCASE,
                            src_w.as_ptr(),
                            src_len,
                            out_w.as_mut_ptr(),
                            needed,
                            core::ptr::null(),
                            core::ptr::null(),
                            0,
                        )
                    };
                    if let Ok(written_usize) = usize::try_from(written) {
                        if let Some(slice) = out_w.get(..written_usize) {
                            if let Ok(folded) = String::from_utf16(slice) {
                                return Zeroizing::new(folded);
                            }
                        }
                    }
                }
            }
        }
    }
    Zeroizing::new(path.to_uppercase())
}

/// Ordered, hashable, zeroizing NTFS-canonical path key (`CRT6-L08` / `CRT7-M3`).
///
/// Ensures decrypted archive entry paths used in collision sets, mutation plans, and verification
/// tables are folded identically to NTFS `$UpCase` (preventing Greek Final Sigma `AΣ`/`Aσ`
/// bypasses) and scrubbed from RAM on drop. `Debug` is permanently redacted (`CRT-16`).
#[derive(Clone)]
pub struct ZeroizedPathKey(Zeroizing<String>);

impl ZeroizedPathKey {
    /// Folds `path` canonically for NTFS case-insensitive comparison inside `Zeroizing<String>`.
    #[must_use]
    pub fn from_ntfs_path(path: &str) -> Self {
        Self(ntfs_case_fold_zeroizing(path))
    }

    /// Wraps an already NTFS-folded `Zeroizing<String>` key directly.
    #[must_use]
    pub const fn from_pre_folded(folded: Zeroizing<String>) -> Self {
        Self(folded)
    }

    /// Returns a child-prefix key (`"<self>/"`) strictly inside `Zeroizing<String>`.
    #[must_use]
    pub fn with_trailing_slash(&self) -> Self {
        let mut s = Zeroizing::new(String::with_capacity(self.0.len().saturating_add(1)));
        s.push_str(self.0.as_str());
        s.push('/');
        Self(s)
    }

    /// Borrows the canonical folded key string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Returns `true` when this key starts with `prefix`.
    #[must_use]
    pub fn starts_with_key(&self, prefix: &Self) -> bool {
        self.0.as_str().starts_with(prefix.0.as_str())
    }
}

impl PartialEq for ZeroizedPathKey {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_str() == other.0.as_str()
    }
}

impl Eq for ZeroizedPathKey {}

impl PartialOrd for ZeroizedPathKey {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

impl Ord for ZeroizedPathKey {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        self.0.as_str().cmp(other.0.as_str())
    }
}

impl Hash for ZeroizedPathKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.as_str().hash(state);
    }
}

impl fmt::Debug for ZeroizedPathKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizedPathKey([REDACTED])")
    }
}

/// Opens a regular file for reading without following symlinks or ancestor junctions (`EXT-FINAL-03`).
///
/// Validates all existing path ancestors, opens `path` with `FILE_FLAG_OPEN_REPARSE_POINT` on
/// Windows, and verifies the opened handle's metadata (`!is_reparse_or_symlink` and `is_file()`).
///
/// # Errors
/// Returns [`CryptoError::SymlinkRejected`], [`CryptoError::NotARegularFile`],
/// [`CryptoError::InvalidDestinationType`], or [`CryptoError::Io`].
pub fn open_regular_file_no_follow(path: &Path) -> Result<(File, u64), CryptoError> {
    open_regular_file_no_follow_with_share(path, false)
}

/// Opens a regular file without following symlinks, optionally denying concurrent writers/deleters.
///
/// When `deny_write_delete` is `true` on Windows, opens the handle with `FILE_SHARE_READ` only so
/// concurrent writers or deleters cannot mutate or swap the file underneath active streaming
/// readers (`EXT-FINAL-27`).
///
/// # Errors
/// Returns [`CryptoError::SymlinkRejected`], [`CryptoError::NotARegularFile`],
/// [`CryptoError::InvalidDestinationType`], or [`CryptoError::Io`].
pub fn open_regular_file_no_follow_with_share(
    path: &Path,
    deny_write_delete: bool,
) -> Result<(File, u64), CryptoError> {
    crate::engine::validate_path_ancestors_no_symlinks(path)?;
    let meta = fs::symlink_metadata(path)?;
    if crate::format::is_reparse_or_symlink(&meta) {
        return Err(CryptoError::SymlinkRejected {
            path: path.display().to_string(),
        });
    }
    if !meta.is_file() {
        return Err(CryptoError::NotARegularFile);
    }

    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        };
        let mut opts = OpenOptions::new();
        opts.read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        if deny_write_delete {
            opts.share_mode(FILE_SHARE_READ);
        }
        opts.open(path)?
    };
    #[cfg(not(windows))]
    let file = {
        let _ = deny_write_delete;
        File::open(path)?
    };

    let handle_meta = file.metadata()?;
    if crate::format::is_reparse_or_symlink(&handle_meta) {
        drop(file);
        return Err(CryptoError::SymlinkRejected {
            path: path.display().to_string(),
        });
    }
    if !handle_meta.is_file() {
        drop(file);
        return Err(CryptoError::NotARegularFile);
    }
    Ok((file, handle_meta.len()))
}

/// Queries the immutable Win32 file identity `(dwVolumeSerialNumber, nFileIndexHigh, nFileIndexLow)`
/// of an already-open file handle (`EXT-FINAL-27`). Returns `Ok(None)` on non-Windows platforms.
///
/// # Errors
/// Returns [`io::Error`] if `GetFileInformationByHandle` fails.
#[cfg(windows)]
pub(crate) fn file_handle_identity(file: &File) -> io::Result<Option<(u32, u32, u32)>> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };

    let handle: HANDLE = file.as_raw_handle();
    let mut info = core::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
    // SAFETY: `handle` is a valid open Win32 file handle owned by `file`, and `info` points to a
    // properly aligned writable `BY_HANDLE_FILE_INFORMATION` struct.
    let ok = unsafe { GetFileInformationByHandle(handle, info.as_mut_ptr()) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `GetFileInformationByHandle` returned non-zero and initialized `info`.
    let info = unsafe { info.assume_init() };
    Ok(Some((
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    )))
}

#[cfg(not(windows))]
pub(crate) const fn file_handle_identity(_file: &File) -> io::Result<Option<(u32, u32, u32)>> {
    Ok(None)
}

/// Reads until `buf` is completely filled or true EOF is reached (`read() == 0`).
///
/// Retries transparently on `ErrorKind::Interrupted`. Closes legacy Java defect `AUD-04`, where
/// short reads mid-stream caused spurious `0x7F` padding insertion.
///
/// # Errors
/// Propagates any non-`Interrupted` I/O error from `reader`.
pub fn read_full_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let Some(slice) = buf.get_mut(filled..) else {
            break;
        };
        match reader.read(slice) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// Reads exactly `buf.len()` bytes or returns `Ok(false)` if EOF occurs at byte 0,
/// or `Err(UnexpectedEof)` if truncated mid-buffer.
///
/// # Errors
/// Returns `io::ErrorKind::UnexpectedEof` on partial block truncation or propagates underlying I/O errors.
pub fn read_exact_or_clean_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<bool> {
    let n = read_full_or_eof(reader, buf)?;
    if n == 0 {
        Ok(false)
    } else if n < buf.len() {
        Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("truncated block: read {n} of {} bytes", buf.len()),
        ))
    } else {
        Ok(true)
    }
}

/// Buffered reader backed by `Zeroizing<Vec<u8>>` so buffered plaintext/ciphertext bytes are
/// deterministically scrubbed via anti-DSE zeroization on drop (happy path, error, or cancel).
pub struct ZeroizingBufReader<R> {
    inner: R,
    buf: Zeroizing<Vec<u8>>,
    pos: usize,
    cap: usize,
}

impl<R> ZeroizingBufReader<R> {
    /// Creates a new zeroizing buffered reader with the given buffer capacity (minimum 1 byte).
    #[must_use]
    pub fn with_capacity(capacity: usize, inner: R) -> Self {
        Self {
            inner,
            buf: Zeroizing::new(vec![0u8; capacity.max(1)]),
            pos: 0,
            cap: 0,
        }
    }

    /// Consumes the reader, scrubs its internal buffer, and returns the underlying reader.
    #[must_use]
    pub fn into_inner(mut self) -> R {
        self.buf.zeroize();
        self.inner
    }
}

impl<R: Read> Read for ZeroizingBufReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }

        if self.pos >= self.cap {
            if out.len() >= self.buf.len() {
                return self.inner.read(out);
            }
            let n = self.inner.read(self.buf.as_mut_slice())?;
            self.pos = 0;
            self.cap = n;
            if n == 0 {
                return Ok(0);
            }
        }

        let avail = self.cap.saturating_sub(self.pos);
        let take = avail.min(out.len());
        if let (Some(src), Some(dst)) =
            (self.buf.get(self.pos..self.pos + take), out.get_mut(..take))
        {
            dst.copy_from_slice(src);
            self.pos += take;
            Ok(take)
        } else {
            Ok(0)
        }
    }
}

impl<R: Seek> Seek for ZeroizingBufReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let adjusted = match pos {
            SeekFrom::Current(offset) => {
                let unread = i64::try_from(self.cap.saturating_sub(self.pos)).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "buffered unread offset overflow",
                    )
                })?;
                let delta = offset.checked_sub(unread).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "seek offset underflow")
                })?;
                SeekFrom::Current(delta)
            }
            other => other,
        };
        self.pos = 0;
        self.cap = 0;
        self.inner.seek(adjusted)
    }

    fn stream_position(&mut self) -> io::Result<u64> {
        let raw = self.inner.stream_position()?;
        let unread = u64::try_from(self.cap.saturating_sub(self.pos)).unwrap_or(0);
        Ok(raw.saturating_sub(unread))
    }
}

/// Buffered writer backed by `Zeroizing<Vec<u8>>` so buffered plaintext/ciphertext bytes are
/// deterministically scrubbed via anti-DSE zeroization on drop (including error/cancel paths).
pub struct ZeroizingBufWriter<W: Write> {
    inner: W,
    buf: Zeroizing<Vec<u8>>,
    filled: usize,
}

impl<W: Write> ZeroizingBufWriter<W> {
    /// Creates a new zeroizing buffered writer with the given buffer capacity (minimum 1 byte).
    #[must_use]
    pub fn with_capacity(capacity: usize, inner: W) -> Self {
        Self {
            inner,
            buf: Zeroizing::new(vec![0u8; capacity.max(1)]),
            filled: 0,
        }
    }

    fn flush_buf(&mut self) -> io::Result<()> {
        let mut written = 0usize;
        while written < self.filled {
            let Some(slice) = self.buf.get(written..self.filled) else {
                break;
            };
            match self.inner.write(slice) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to flush zeroizing write buffer",
                    ));
                }
                Ok(n) => written += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    if written > 0 {
                        let remaining = self.filled.saturating_sub(written);
                        self.buf.copy_within(written..self.filled, 0);
                        if let Some(tail) = self.buf.get_mut(remaining..self.filled) {
                            tail.zeroize();
                        }
                        self.filled = remaining;
                    }
                    return Err(e);
                }
            }
        }
        if let Some(used) = self.buf.get_mut(..self.filled) {
            used.zeroize();
        }
        self.filled = 0;
        Ok(())
    }

    /// Flushes all buffered bytes to the underlying writer, scrubs the buffer, and returns `W`.
    ///
    /// # Errors
    /// Propagates any I/O error encountered while flushing buffered bytes.
    pub fn into_inner(mut self) -> io::Result<W> {
        self.flush_buf()?;
        self.buf.zeroize();
        Ok(self.inner)
    }
}

impl<W: Write> Write for ZeroizingBufWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        if self.filled + data.len() > self.buf.len() {
            self.flush_buf()?;
        }
        if data.len() >= self.buf.len() {
            self.inner.write(data)
        } else if let Some(dst) = self.buf.get_mut(self.filled..self.filled + data.len()) {
            dst.copy_from_slice(data);
            self.filled += data.len();
            Ok(data.len())
        } else {
            Ok(0)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_buf()?;
        self.inner.flush()
    }
}

/// Same-directory temporary file writer that guarantees atomic persistence (`AUD-03`):
/// - Writes exclusively into a unique temp file in the destination parent directory.
/// - On Windows NTFS, arms kernel `FILE_DISPOSITION_INFO` (`DeleteFile = 1`) immediately on
///   creation so even abrupt `TerminateProcess` (`SIGKILL`) or `panic = "abort"` leaves `0` `.tmp`
///   files, then disarms it strictly after `flush()` + `sync_all()` right before `MoveFileExW`.
/// - Deterministically deletes the temporary file on drop if `commit` was not reached (error/cancel).
pub struct AtomicTempFile {
    temp_path: PathBuf,
    file: Option<File>,
    committed: bool,
    #[cfg(windows)]
    delete_on_close_armed: bool,
}

impl AtomicTempFile {
    /// Creates a new uniquely named temporary file in the same directory as `dest_path`.
    ///
    /// # Errors
    /// Propagates filesystem errors when creating parent directories or allocating the temp file.
    pub fn create_for_destination(dest_path: &Path) -> io::Result<Self> {
        crate::engine::validate_file_output_path(dest_path).map_err(|err| match err {
            crate::error::CryptoError::Io(io_err) => io_err,
            other => io::Error::new(io::ErrorKind::InvalidInput, other.to_string()),
        })?;
        crate::engine::validate_path_ancestors_no_symlinks(dest_path).map_err(|err| match err {
            crate::error::CryptoError::Io(io_err) => io_err,
            other => io::Error::new(io::ErrorKind::InvalidInput, other.to_string()),
        })?;
        let parent = dest_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if !parent.exists() {
            fs::create_dir_all(parent)?;
        }

        let pid = std::process::id();
        for _ in 0..64 {
            let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let file_name = format!(".pccryptor.{pid}.{seq}.tmp");
            let temp_path = parent.join(file_name);
            match open_temp_file(&temp_path) {
                Ok(file) => {
                    #[cfg(windows)]
                    let delete_on_close_armed = set_delete_on_close(&file, true).is_ok();
                    return Ok(Self {
                        temp_path,
                        file: Some(file),
                        committed: false,
                        #[cfg(windows)]
                        delete_on_close_armed,
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }

        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to allocate unique temporary file name",
        ))
    }

    /// Returns the path of the underlying temporary file.
    #[must_use]
    pub fn temp_path(&self) -> &Path {
        &self.temp_path
    }

    /// Mutable access to the open temporary `File` handle.
    ///
    /// # Errors
    /// Returns an I/O error if the temporary file handle was already closed.
    pub fn file_mut(&mut self) -> io::Result<&mut File> {
        self.file
            .as_mut()
            .ok_or_else(|| io::Error::other("temporary file handle already closed"))
    }

    /// Flushes, fsyncs (`sync_all`), disarms kernel delete-on-close, and atomically replaces
    /// `dest_path` strictly under the still-open exclusive (`share_mode(0)`) handle via
    /// handle-based `FileRenameInfo` on Windows (`CRT-20`, eliminating the post-close TOCTOU swap
    /// window).
    ///
    /// # Errors
    /// Returns `AlreadyExists` if `dest_path` exists and `overwrite == false`, rejects symlinks
    /// via `symlink_metadata`, or propagates flush/sync/replace I/O errors (cleaning up the
    /// temporary file on drop).
    pub fn commit(mut self, dest_path: &Path, overwrite: bool) -> io::Result<()> {
        // CRT2-L8: Fail closed if caller attempts to commit into a different parent directory
        // than the directory where `AtomicTempFile` was created.
        let expected_parent = dest_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let actual_parent = self
            .temp_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if expected_parent != actual_parent {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "destination parent ({}) does not match temporary file parent ({})",
                    dest_path.display(),
                    self.temp_path.display()
                ),
            ));
        }
        crate::engine::validate_file_output_path(dest_path).map_err(|err| match err {
            crate::error::CryptoError::Io(io_err) => io_err,
            other => io::Error::new(io::ErrorKind::InvalidInput, other.to_string()),
        })?;
        crate::engine::validate_path_ancestors_no_symlinks(dest_path).map_err(|err| match err {
            crate::error::CryptoError::Io(io_err) => io_err,
            other => io::Error::new(io::ErrorKind::InvalidInput, other.to_string()),
        })?;
        match fs::symlink_metadata(dest_path) {
            Ok(meta) => {
                if crate::format::is_reparse_or_symlink(&meta) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "destination symlink or reparse point rejected: {}",
                            dest_path.display()
                        ),
                    ));
                }
                if meta.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("destination path is a directory: {}", dest_path.display()),
                    ));
                }
                if !overwrite {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("destination file already exists: {}", dest_path.display()),
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }

        if let Some(mut f) = self.file.take() {
            f.flush()?;
            f.sync_all()?;
            #[cfg(windows)]
            {
                if self.delete_on_close_armed {
                    set_delete_on_close(&f, false)?;
                    self.delete_on_close_armed = false;
                }
                if let Err(err) = handle_replace_file_windows(&f, dest_path, overwrite) {
                    let _ = set_delete_on_close(&f, true);
                    self.delete_on_close_armed = true;
                    return Err(err);
                }
                drop(f);
                self.committed = true;
                return Ok(());
            }
            #[cfg(not(windows))]
            {
                drop(f);
            }
        }

        #[cfg(not(windows))]
        {
            replace_file(&self.temp_path, dest_path, overwrite)?;
            self.committed = true;
            Ok(())
        }
        #[cfg(windows)]
        {
            Err(io::Error::other("temporary file handle already closed"))
        }
    }
}

impl Write for AtomicTempFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file_mut()?.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file_mut()?.flush()
    }
}

impl Drop for AtomicTempFile {
    fn drop(&mut self) {
        let _ = self.file.take();
        if !self.committed {
            let _ = fs::remove_file(&self.temp_path);
        }
    }
}

fn open_temp_file(temp_path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            DELETE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE,
        };

        // CRT-20: Exclusive `share_mode(0)` + `FILE_FLAG_OPEN_REPARSE_POINT` prevents concurrent
        // readers/writers or reparse-point redirection while writing & committing `.tmp`.
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .access_mode(FILE_GENERIC_WRITE | DELETE)
            .open(temp_path)
    }
    #[cfg(not(windows))]
    {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(temp_path)
    }
}

#[cfg(windows)]
fn set_delete_on_close(file: &File, delete_on_close: bool) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        FileDispositionInfo, SetFileInformationByHandle, FILE_DISPOSITION_INFO,
    };

    let info = FILE_DISPOSITION_INFO {
        DeleteFile: u8::from(delete_on_close),
    };
    let size = u32::try_from(core::mem::size_of::<FILE_DISPOSITION_INFO>())
        .map_err(|_| io::Error::other("FILE_DISPOSITION_INFO size overflow"))?;
    let handle: HANDLE = file.as_raw_handle();
    // SAFETY: `handle` is an open Win32 file handle owned by `file` with `DELETE` access, and
    // `info` is a properly initialized `FILE_DISPOSITION_INFO` struct of exact byte size `size`.
    let ok = unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfo,
            core::ptr::from_ref(&info).cast(),
            size,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn query_handle_dir_prefix_wide(
    handle: windows_sys::Win32::Foundation::HANDLE,
) -> io::Result<Zeroizing<Vec<u16>>> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetFinalPathNameByHandleW, FILE_NAME_NORMALIZED, VOLUME_NAME_DOS,
    };

    let flags = FILE_NAME_NORMALIZED | VOLUME_NAME_DOS;
    // SAFETY: Queries required UTF-16 buffer length for the open handle's canonical DOS path.
    let req_len = unsafe { GetFinalPathNameByHandleW(handle, core::ptr::null_mut(), 0, flags) };
    if req_len == 0 {
        return Err(io::Error::last_os_error());
    }
    let req_usize = usize::try_from(req_len)
        .map_err(|_| io::Error::other("GetFinalPathNameByHandleW length overflow"))?;
    let mut path_buf = Zeroizing::new(vec![0u16; req_usize]);
    // SAFETY: `path_buf` holds `req_len` `u16` elements for `GetFinalPathNameByHandleW`.
    let written =
        unsafe { GetFinalPathNameByHandleW(handle, path_buf.as_mut_ptr(), req_len, flags) };
    if written == 0 {
        return Err(io::Error::last_os_error());
    }
    let written_usize = usize::try_from(written)
        .map_err(|_| io::Error::other("GetFinalPathNameByHandleW written overflow"))?;
    if written_usize >= path_buf.len() {
        return Err(io::Error::other(
            "GetFinalPathNameByHandleW returned truncated or overflowing length",
        ));
    }
    let last_sep = path_buf
        .get(..written_usize)
        .ok_or_else(|| io::Error::other("GetFinalPathNameByHandleW short buffer"))?
        .iter()
        .rposition(|&c| c == u16::from(b'\\'))
        .ok_or_else(|| {
            io::Error::other("open temp handle final path has no directory separator")
        })?;
    path_buf.truncate(last_sep.saturating_add(1));
    Ok(path_buf)
}

#[cfg(windows)]
fn handle_replace_file_windows(file: &File, dest_path: &Path, overwrite: bool) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        FileRenameInfo, SetFileInformationByHandle, FILE_RENAME_INFO, FILE_RENAME_INFO_0,
    };

    let dest_leaf = dest_path.file_name().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "destination has no filename")
    })?;
    let leaf_wide: Zeroizing<Vec<u16>> = Zeroizing::new(dest_leaf.encode_wide().collect());
    if leaf_wide.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "destination filename is empty",
        ));
    }
    // CRT8-M2: Defensively reject trailing '.' (0x002E) or ' ' (0x0020) on `dest_leaf` so
    // `SetFileInformationByHandle(FileRenameInfo)` with `\\?\` prefix can never commit an
    // undeletable NT-namespace NTFS file.
    if matches!(leaf_wide.last().copied(), Some(0x002E | 0x0020)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "destination filename must not end with '.' or ' ' on Windows",
        ));
    }

    let handle: HANDLE = file.as_raw_handle();
    let dir_prefix = query_handle_dir_prefix_wide(handle)?;

    let target_units = dir_prefix
        .len()
        .checked_add(leaf_wide.len())
        .ok_or_else(|| io::Error::other("FILE_RENAME_INFO target units overflow"))?;
    let name_offset = core::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let name_byte_len = target_units
        .checked_mul(2)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| io::Error::other("FILE_RENAME_INFO name byte length overflow"))?;
    let total_bytes = name_offset
        .checked_add(target_units.saturating_add(1).saturating_mul(2))
        .ok_or_else(|| io::Error::other("FILE_RENAME_INFO struct size overflow"))?;
    let total_u32 = u32::try_from(total_bytes)
        .map_err(|_| io::Error::other("FILE_RENAME_INFO struct size u32 overflow"))?;
    let word_count = total_bytes.div_ceil(core::mem::size_of::<usize>());
    let mut raw_words = Zeroizing::new(vec![0usize; word_count]);

    const {
        assert!(core::mem::align_of::<usize>() >= core::mem::align_of::<FILE_RENAME_INFO>());
        assert!(core::mem::offset_of!(FILE_RENAME_INFO, FileName).is_multiple_of(2));
    }

    // CRT2-L8: Initialize all 4 union bytes deterministically via `Flags: u32`
    // (`0` = do not replace, `1` = `ReplaceIfExists`, upper 3 bytes strictly zero).
    let header = FILE_RENAME_INFO {
        Anonymous: FILE_RENAME_INFO_0 {
            Flags: u32::from(u8::from(overwrite)),
        },
        RootDirectory: core::ptr::null_mut(),
        FileNameLength: name_byte_len,
        FileName: [0],
    };
    // SAFETY: `raw_words` is `usize`-aligned (`>= align_of::<FILE_RENAME_INFO>()` and `>= 2` for
    // `u16`, verified by `const` assertions above) and sized `>= total_bytes`. Writing `header`
    // initializes the fixed prefix, and copying `dir_prefix` + `leaf_wide` + NUL initializes
    // `FileName[..]`.
    unsafe {
        core::ptr::write(raw_words.as_mut_ptr().cast::<FILE_RENAME_INFO>(), header);
        let name_dst = raw_words.as_mut_ptr().cast::<u16>().add(name_offset / 2);
        core::ptr::copy_nonoverlapping(dir_prefix.as_ptr(), name_dst, dir_prefix.len());
        core::ptr::copy_nonoverlapping(
            leaf_wide.as_ptr(),
            name_dst.add(dir_prefix.len()),
            leaf_wide.len(),
        );
        *name_dst.add(target_units) = 0;
    }

    // SAFETY: `handle` is an open exclusive Win32 handle with `DELETE` access and `raw_words`
    // holds a valid aligned `FILE_RENAME_INFO` of exact byte size `total_u32`.
    let ok = unsafe {
        SetFileInformationByHandle(handle, FileRenameInfo, raw_words.as_ptr().cast(), total_u32)
    };
    if ok == 0 {
        let err = io::Error::last_os_error();
        if !overwrite && matches!(err.raw_os_error(), Some(80 | 183)) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("destination file already exists: {}", dest_path.display()),
            ));
        }
        return Err(err);
    }
    Ok(())
}

#[cfg(not(windows))]
fn replace_file(src: &Path, dest: &Path, overwrite: bool) -> io::Result<()> {
    if !overwrite && fs::symlink_metadata(dest).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("destination file already exists: {}", dest.display()),
        ));
    }
    fs::rename(src, dest)
}

/// Borrowed directory entry metadata yielded by [`read_dir_zeroizing`].
///
/// On Windows, entries are read directly from the kernel (`GetFileInformationByHandleEx` with
/// `FileFullDirectoryInfo`) into a caller-owned [`Zeroizing`] buffer instead of calling
/// `FindFirstFileExW`, eliminating unzeroized UTF-16LE sibling filename remnants in
/// `GetProcessHeap()` after Explorer or Viewer closes.
#[derive(Debug, Clone, Copy)]
pub struct ZeroizingDirEntry<'a> {
    #[cfg(windows)]
    dir_handle: windows_sys::Win32::Foundation::HANDLE,
    #[cfg(windows)]
    name_utf16: &'a [u16],
    #[cfg(not(windows))]
    dir_path: &'a Path,
    #[cfg(not(windows))]
    name_utf8: &'a str,
    pub is_dir: bool,
    pub is_file: bool,
    pub is_reparse_point: bool,
    pub size_bytes: u64,
    pub modified_unix_secs: Option<i64>,
}

impl ZeroizingDirEntry<'_> {
    /// Reads up to `out.len()` leading bytes of this regular file entry without constructing a
    /// full Win32 DOS path or calling `CreateFileW`.
    ///
    /// On Windows, opens the entry directly relative to the already-validated parent directory
    /// handle via `ntdll!NtCreateFile` (`RootDirectory = dir_handle`, `FILE_OPEN_REPARSE_POINT |
    /// FILE_NON_DIRECTORY_FILE`), completely bypassing `RtlDosPathNameToRelativeNtPathName_U` so
    /// zero unzeroized UTF-16LE sibling filenames are ever allocated on `GetProcessHeap()`
    /// (`KB-11-01`).
    #[must_use]
    pub fn read_prefix(&self, out: &mut [u8]) -> usize {
        if !self.is_file || self.is_reparse_point || out.is_empty() {
            return 0;
        }
        #[cfg(windows)]
        {
            read_relative_file_prefix_windows(self.dir_handle, self.name_utf16, out)
        }
        #[cfg(not(windows))]
        {
            let path = self.join_path(self.dir_path);
            let Ok(mut file) = File::open(&path) else {
                return 0;
            };
            let Ok(meta) = file.metadata() else {
                return 0;
            };
            if crate::format::is_reparse_or_symlink(&meta) || !meta.is_file() {
                return 0;
            }
            read_full_or_eof(&mut file, out).unwrap_or(0)
        }
    }

    /// Decodes the entry filename into a pre-allocated [`Zeroizing<String>`] with zero heap
    /// reallocations so no unzeroized intermediate UTF-8 buffer is ever freed (`KB-11-11`).
    #[must_use]
    pub fn file_name_zeroizing(&self) -> Zeroizing<String> {
        #[cfg(windows)]
        {
            let mut out = Zeroizing::new(String::with_capacity(
                self.name_utf16.len().saturating_mul(3),
            ));
            for res in char::decode_utf16(self.name_utf16.iter().copied()) {
                out.push(res.unwrap_or(char::REPLACEMENT_CHARACTER));
            }
            out
        }
        #[cfg(not(windows))]
        {
            Zeroizing::new(self.name_utf8.to_owned())
        }
    }

    /// Joins this entry's filename onto `parent`.
    #[must_use]
    pub fn join_path(&self, parent: &Path) -> PathBuf {
        #[cfg(windows)]
        {
            use std::ffi::OsString;
            use std::os::windows::ffi::OsStringExt;

            parent.join(OsString::from_wide(self.name_utf16))
        }
        #[cfg(not(windows))]
        {
            parent.join(self.name_utf8)
        }
    }
}

/// Enumerates direct children of `dir` (skipping `.` and `..`) while keeping all kernel-returned
/// directory buffers strictly inside [`Zeroizing`] memory.
///
/// Iteration stops early when `visit` returns `false`.
///
/// # Errors
/// Returns an [`io::Error`] if `dir` cannot be opened or queried as a directory.
pub fn read_dir_zeroizing<F>(dir: &Path, mut visit: F) -> io::Result<()>
where
    F: FnMut(&ZeroizingDirEntry<'_>) -> bool,
{
    crate::engine::validate_path_ancestors_no_symlinks(dir).map_err(|err| match err {
        CryptoError::Io(io_err) => io_err,
        other => io::Error::new(io::ErrorKind::InvalidInput, other.to_string()),
    })?;
    #[cfg(windows)]
    {
        read_dir_zeroizing_windows(dir, &mut visit)
    }
    #[cfg(not(windows))]
    {
        for entry_res in fs::read_dir(dir)? {
            let Ok(entry) = entry_res else {
                continue;
            };
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let is_reparse_point = crate::format::is_reparse_or_symlink(&meta);
            let is_dir = meta.is_dir();
            let is_file = meta.is_file() && !is_reparse_point;
            let modified_unix_secs = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .and_then(|d| i64::try_from(d.as_secs()).ok());
            let name = Zeroizing::new(entry.file_name().to_string_lossy().into_owned());
            let view = ZeroizingDirEntry {
                dir_path: dir,
                name_utf8: name.as_str(),
                is_dir,
                is_file,
                is_reparse_point,
                size_bytes: meta.len(),
                modified_unix_secs,
            };
            if !visit(&view) {
                break;
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
fn read_dir_zeroizing_windows<F>(dir: &Path, visit: &mut F) -> io::Result<()>
where
    F: FnMut(&ZeroizingDirEntry<'_>) -> bool,
{
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_FILES, HANDLE};
    use windows_sys::Win32::Storage::FileSystem::{
        FileFullDirectoryInfo, FileFullDirectoryRestartInfo, GetFileInformationByHandleEx,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    const INIT_BUF_U64S: usize = 2048; // 16 KiB, 8-byte aligned
    const LARGE_BUF_U64S: usize = 8192; // 64 KiB fallback for huge single entries

    let dir_file = OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dir)?;
    let dir_meta = dir_file.metadata()?;
    if crate::format::is_reparse_or_symlink(&dir_meta) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "symlink or reparse point directory rejected",
        ));
    }
    if !dir_meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a directory",
        ));
    }
    let handle: HANDLE = dir_file.as_raw_handle();

    let mut buf = Zeroizing::new(vec![0u64; INIT_BUF_U64S]);
    let mut first_call = true;

    loop {
        buf.as_mut_slice().zeroize();
        let info_class = if first_call {
            FileFullDirectoryRestartInfo
        } else {
            FileFullDirectoryInfo
        };
        let byte_len = buf.len().saturating_mul(core::mem::size_of::<u64>());
        let buf_bytes_u32 = u32::try_from(byte_len).unwrap_or(u32::MAX);
        // SAFETY: `handle` is an open directory handle owned by `dir_file` with
        // `FILE_LIST_DIRECTORY` access, and `buf` provides `buf_bytes_u32` writable 8-byte-aligned bytes.
        let ok = unsafe {
            GetFileInformationByHandleEx(handle, info_class, buf.as_mut_ptr().cast(), buf_bytes_u32)
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            let code = err.raw_os_error().and_then(|c| u32::try_from(c).ok());
            if code == Some(ERROR_NO_MORE_FILES) {
                break;
            }
            if code == Some(ERROR_MORE_DATA) && buf.len() < LARGE_BUF_U64S {
                buf.as_mut_slice().zeroize();
                *buf = vec![0u64; LARGE_BUF_U64S];
                continue;
            }
            buf.as_mut_slice().zeroize();
            return Err(err);
        }
        first_call = false;
        if !visit_full_dir_info_batch(handle, &buf, visit) {
            break;
        }
    }

    buf.as_mut_slice().zeroize();
    Ok(())
}

#[cfg(windows)]
mod nt_rel_open {
    use core::ffi::c_void;
    use windows_sys::Win32::Foundation::HANDLE;

    #[repr(C)]
    pub(super) struct UnicodeString {
        pub length: u16,
        pub maximum_length: u16,
        pub buffer: *mut u16,
    }

    #[repr(C)]
    pub(super) struct ObjectAttributes {
        pub length: u32,
        pub root_directory: HANDLE,
        pub object_name: *mut UnicodeString,
        pub attributes: u32,
        pub security_descriptor: *mut c_void,
        pub security_quality_of_service: *mut c_void,
    }

    #[repr(C)]
    pub(super) struct IoStatusBlock {
        pub status_or_pointer: usize,
        pub information: usize,
    }

    #[link(name = "ntdll")]
    extern "system" {
        pub(super) fn NtCreateFile(
            file_handle: *mut HANDLE,
            desired_access: u32,
            object_attributes: *mut ObjectAttributes,
            io_status_block: *mut IoStatusBlock,
            allocation_size: *mut i64,
            file_attributes: u32,
            share_access: u32,
            create_disposition: u32,
            create_options: u32,
            ea_buffer: *mut c_void,
            ea_length: u32,
        ) -> i32;
    }
}

#[cfg(windows)]
fn read_relative_file_prefix_windows(
    dir_handle: windows_sys::Win32::Foundation::HANDLE,
    name_utf16: &[u16],
    out: &mut [u8],
) -> usize {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const FILE_OPEN: u32 = 0x0000_0001;
    const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
    const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
    const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    if dir_handle.is_null() || name_utf16.is_empty() || out.is_empty() {
        return 0;
    }
    let Some(name_bytes) = name_utf16
        .len()
        .checked_mul(2)
        .and_then(|n| u16::try_from(n).ok())
    else {
        return 0;
    };

    let mut unicode_name = nt_rel_open::UnicodeString {
        length: name_bytes,
        maximum_length: name_bytes,
        buffer: name_utf16.as_ptr().cast_mut(),
    };
    let mut obj_attrs = nt_rel_open::ObjectAttributes {
        length: u32::try_from(core::mem::size_of::<nt_rel_open::ObjectAttributes>()).unwrap_or(48),
        root_directory: dir_handle,
        object_name: core::ptr::from_mut(&mut unicode_name),
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: core::ptr::null_mut(),
        security_quality_of_service: core::ptr::null_mut(),
    };
    let mut io_status = nt_rel_open::IoStatusBlock {
        status_or_pointer: 0,
        information: 0,
    };
    let mut file_handle: HANDLE = core::ptr::null_mut();

    // SAFETY: `dir_handle` is a valid live directory handle owned by `read_dir_zeroizing_windows`;
    // `unicode_name` points to `name_utf16` (`name_bytes` valid bytes) for the synchronous call;
    // `NtCreateFile` opens relative to `dir_handle` without allocating a DOS-to-NT path copy on
    // `GetProcessHeap()`.
    let status = unsafe {
        nt_rel_open::NtCreateFile(
            core::ptr::from_mut(&mut file_handle),
            FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            core::ptr::from_mut(&mut obj_attrs),
            core::ptr::from_mut(&mut io_status),
            core::ptr::null_mut(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            core::ptr::null_mut(),
            0,
        )
    };
    if status < 0 || file_handle.is_null() {
        return 0;
    }

    // SAFETY: `NtCreateFile` succeeded (`status >= 0`) and transferred ownership of a fresh valid
    // non-null synchronous kernel file handle to `file_handle`, closed deterministically on drop.
    let mut file = unsafe { File::from_raw_handle(file_handle) };
    let Ok(meta) = file.metadata() else {
        return 0;
    };
    if crate::format::is_reparse_or_symlink(&meta) || !meta.is_file() {
        return 0;
    }
    read_full_or_eof(&mut file, out).unwrap_or(0)
}

#[cfg(windows)]
fn visit_full_dir_info_batch<F>(
    dir_handle: windows_sys::Win32::Foundation::HANDLE,
    buf: &[u64],
    visit: &mut F,
) -> bool
where
    F: FnMut(&ZeroizingDirEntry<'_>) -> bool,
{
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FULL_DIR_INFO,
    };

    const WINDOWS_TO_UNIX_EPOCH_TICKS: i64 = 116_444_736_000_000_000;

    let total_bytes = buf.len().saturating_mul(core::mem::size_of::<u64>());
    let base_ptr = buf.as_ptr().cast::<u8>();
    // SAFETY: `buf` is `&[u64]` (8-byte aligned, strictly >= 2-byte `u16` alignment) and holds
    // `buf.len() * 4` initialized `u16` values.
    let buf_u16 = unsafe {
        core::slice::from_raw_parts(buf.as_ptr().cast::<u16>(), buf.len().saturating_mul(4))
    };
    let name_field_off = core::mem::offset_of!(FILE_FULL_DIR_INFO, FileName);
    let header_min = core::mem::size_of::<FILE_FULL_DIR_INFO>();
    let mut offset = 0usize;

    while offset
        .checked_add(header_min)
        .is_some_and(|end| end <= total_bytes)
    {
        // SAFETY: `offset + header_min <= total_bytes`, so reading `FILE_FULL_DIR_INFO` stays
        // strictly within the initialized kernel-filled buffer `buf`.
        let info =
            unsafe { core::ptr::read_unaligned(base_ptr.add(offset).cast::<FILE_FULL_DIR_INFO>()) };
        let name_bytes = usize::try_from(info.FileNameLength).unwrap_or(0);
        let valid_name_span = (name_bytes % 2 == 0)
            .then(|| {
                let start = offset.checked_add(name_field_off)?;
                let end = start.checked_add(name_bytes)?;
                (name_bytes > 0 && start % 2 == 0 && end <= total_bytes)
                    .then_some((start / 2, end / 2))
            })
            .flatten();

        if let Some((u16_start, u16_end)) = valid_name_span {
            if let Some(name_slice) = buf_u16.get(u16_start..u16_end) {
                if !matches!(name_slice, [0x002E] | [0x002E, 0x002E]) {
                    let attrs = info.FileAttributes;
                    let is_reparse_point = (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                    let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
                    let is_file =
                        !is_dir && !is_reparse_point && (attrs & FILE_ATTRIBUTE_DEVICE) == 0;
                    let size_bytes = u64::try_from(info.EndOfFile.max(0)).unwrap_or(0);
                    let modified_unix_secs = (info.LastWriteTime > 0)
                        .then(|| {
                            info.LastWriteTime
                                .checked_sub(WINDOWS_TO_UNIX_EPOCH_TICKS)
                                .map(|ticks| ticks.div_euclid(10_000_000))
                        })
                        .flatten();
                    let entry = ZeroizingDirEntry {
                        dir_handle,
                        name_utf16: name_slice,
                        is_dir,
                        is_file,
                        is_reparse_point,
                        size_bytes,
                        modified_unix_secs,
                    };
                    if !visit(&entry) {
                        return false;
                    }
                }
            }
        }

        if info.NextEntryOffset == 0 {
            break;
        }
        let step = usize::try_from(info.NextEntryOffset).unwrap_or(0);
        if step == 0 {
            break;
        }
        let Some(next_off) = offset.checked_add(step) else {
            break;
        };
        offset = next_off;
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct FailAfterWriter {
        remaining_ok: usize,
        written: Vec<u8>,
    }

    impl Write for FailAfterWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.remaining_ok == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "simulated failure",
                ));
            }
            let take = buf.len().min(self.remaining_ok);
            self.written.extend_from_slice(&buf[..take]);
            self.remaining_ok -= take;
            Ok(take)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn zeroizing_buf_reader_and_writer_scrub_on_happy_and_error_paths() {
        // 1. Reader seek + read + scrub on into_inner.
        let payload = b"PLAINTEXT_READER_CANARY_9876543210";
        let mut reader = ZeroizingBufReader::with_capacity(64, Cursor::new(payload.as_slice()));
        let mut first = [0u8; 10];
        reader.read_exact(&mut first).expect("read first 10");
        assert_eq!(&first, &payload[..10]);
        assert_eq!(reader.stream_position().expect("pos"), 10);
        // Seek back 5 bytes relative to logical position.
        assert_eq!(reader.seek(SeekFrom::Current(-5)).expect("seek"), 5);
        let mut mid = [0u8; 5];
        reader.read_exact(&mut mid).expect("read mid");
        assert_eq!(&mid, &payload[5..10]);
        // Buffer holds plaintext while alive; dropping / into_inner scrubs it.
        assert!(reader.buf.iter().any(|&b| b != 0));
        let _inner = reader.into_inner();

        // 2. Writer happy path: flush_buf scrubs buffered slice immediately.
        let mut writer = ZeroizingBufWriter::with_capacity(64, Vec::<u8>::new());
        writer.write_all(b"WRITER_CANARY_SECRET").expect("write");
        assert!(writer.buf.iter().any(|&b| b != 0));
        writer.flush().expect("flush");
        assert!(
            writer.buf.iter().all(|&b| b == 0),
            "ZeroizingBufWriter must scrub its buffer immediately on flush"
        );
        let out = writer.into_inner().expect("into_inner");
        assert_eq!(out, b"WRITER_CANARY_SECRET");

        // 3. Writer error path: simulated write error leaves partial tail scrubbed properly.
        let failing = FailAfterWriter {
            remaining_ok: 4,
            written: Vec::new(),
        };
        let mut bad_writer = ZeroizingBufWriter::with_capacity(64, failing);
        bad_writer
            .write_all(b"ERR_CANARY_DATA")
            .expect("buffer write");
        let err = bad_writer.flush().expect_err("flush must fail");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        // Flushed tail is zeroized and remaining bytes are zeroized when bad_writer drops.
        drop(bad_writer);
    }

    #[test]
    fn read_dir_zeroizing_enumerates_files_dirs_unicode_and_early_stop() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sub = dir.path().join("подпапка_2026");
        fs::create_dir(&sub).expect("mkdir");
        let f1 = dir.path().join("alpha_canary.txt");
        let f2 = dir.path().join("кириллица_файл.bin");
        fs::write(&f1, b"hello_12345").expect("write f1");
        fs::write(&f2, [0xABu8; 77]).expect("write f2");

        let mut seen: Vec<(String, bool, bool, u64)> = Vec::new();
        read_dir_zeroizing(dir.path(), |entry| {
            assert!(!entry.is_reparse_point);
            let name = entry.file_name_zeroizing();
            assert_eq!(entry.join_path(dir.path()), dir.path().join(name.as_str()));
            let mut prefix = [0u8; 16];
            let got = entry.read_prefix(&mut prefix);
            if name.as_str() == "alpha_canary.txt" {
                assert_eq!(&prefix[..got], b"hello_12345");
            } else if name.as_str() == "кириллица_файл.bin" {
                assert_eq!(got, 16);
                assert_eq!(&prefix[..got], &[0xABu8; 16]);
            } else {
                assert_eq!(got, 0);
            }
            seen.push((
                name.as_str().to_owned(),
                entry.is_dir,
                entry.is_file,
                entry.size_bytes,
            ));
            true
        })
        .expect("read_dir_zeroizing");
        seen.sort();
        assert_eq!(
            seen,
            vec![
                ("alpha_canary.txt".to_owned(), false, true, 11),
                ("кириллица_файл.bin".to_owned(), false, true, 77),
                ("подпапка_2026".to_owned(), true, false, 0),
            ]
        );

        let mut count = 0usize;
        read_dir_zeroizing(dir.path(), |_| {
            count += 1;
            false
        })
        .expect("early stop");
        assert_eq!(count, 1);

        assert!(
            read_dir_zeroizing(&f1, |_| true).is_err(),
            "regular file must return error"
        );
    }

    #[cfg(windows)]
    #[test]
    fn ext_final_03_ancestor_ntfs_junction_rejected_across_dir_and_format_apis() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real_root = dir.path().join("real_root");
        let real_sub = real_root.join("sub");
        fs::create_dir_all(&real_sub).expect("mkdir");
        let sample = real_sub.join("sample.tfs2");
        crate::viewer::encrypt_bytes_to_tfs2_atomic(b"EXT03_SECRET", &sample, b"pw", true, None)
            .expect("encrypt tfs2");

        let junc = dir.path().join("junc_root");
        let ok = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                junc.to_str().expect("utf8"),
                real_root.to_str().expect("utf8"),
            ])
            .output()
            .is_ok_and(|o| o.status.success());
        if !ok {
            return;
        }

        let junc_sub = junc.join("sub");
        let junc_file = junc_sub.join("sample.tfs2");

        assert!(
            read_dir_zeroizing(&junc_sub, |_| true).is_err(),
            "read_dir_zeroizing must reject ancestor NTFS junction"
        );
        assert!(matches!(
            open_regular_file_no_follow(&junc_file),
            Err(CryptoError::SymlinkRejected { .. })
        ));
        assert!(matches!(
            crate::format::inspect_file(&junc_file),
            Err(CryptoError::SymlinkRejected { .. })
        ));
        assert!(matches!(
            crate::format::verify_file(&junc_file, b"pw", None),
            Err(CryptoError::SymlinkRejected { .. })
        ));
        assert!(matches!(
            crate::age_format::inspect_age_file(&junc_file),
            Err(CryptoError::SymlinkRejected { .. })
        ));
        assert!(matches!(
            crate::sos_ssp1::inspect_ssp1_file(&junc_file),
            Err(CryptoError::SymlinkRejected { .. })
        ));
        assert!(matches!(
            crate::sos_tfs1::inspect_sos_tfs1_file(&junc_file),
            Err(CryptoError::SymlinkRejected { .. })
        ));
        let _ = fs::remove_dir(&junc);
    }

    #[test]
    fn crt2_l8_atomic_temp_file_commit_rejects_cross_parent_destination() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dir_a = dir.path().join("dir_a");
        let dir_b = dir.path().join("dir_b");
        fs::create_dir_all(&dir_a).expect("mkdir a");
        fs::create_dir_all(&dir_b).expect("mkdir b");

        let dest_a = dir_a.join("target.bin");
        let dest_b = dir_b.join("target.bin");

        let mut tmp = AtomicTempFile::create_for_destination(&dest_a).expect("create temp");
        let temp_path = tmp.temp_path().to_path_buf();
        tmp.write_all(b"CRT2_L8_CROSS_PARENT_TEST")
            .expect("write temp");

        let err = tmp
            .commit(&dest_b, true)
            .expect_err("committing into a different parent directory MUST fail closed");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(!dest_b.exists(), "cross-parent destination must not exist");
        assert!(!dest_a.exists(), "original destination must not exist");
        assert!(
            !temp_path.exists(),
            "temporary file must be cleaned up on failed cross-parent commit"
        );
    }

    #[cfg(windows)]
    #[test]
    fn crt8_m2_atomic_temp_file_commit_rejects_trailing_dot_and_space_leaf() {
        let dir = tempfile::tempdir().expect("tempdir");
        let existing = dir.path().join("real.tfs2");
        fs::write(&existing, b"EXISTING_STABLE_CONTENT").expect("write existing");

        for bad_leaf in ["vault.tfs2.", "vault2.tfs2 ", "real.tfs2."] {
            let bad_dest = dir.path().join(bad_leaf);
            let mut tmp = AtomicTempFile::create_for_destination(&existing).expect("create temp");
            let temp_path = tmp.temp_path().to_path_buf();
            tmp.write_all(b"MUST_NOT_COMMIT").expect("write temp");

            let err = tmp
                .commit(&bad_dest, true)
                .expect_err("CRT8-M2: trailing dot/space destination MUST be rejected");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(
                !temp_path.exists(),
                "temp file must be deleted on rejected trailing dot/space commit"
            );
        }
        assert_eq!(
            fs::read(&existing).expect("read existing"),
            b"EXISTING_STABLE_CONTENT",
            "existing sibling file must remain completely untouched"
        );
    }

    #[test]
    fn crt7_m3_zeroized_path_key_folds_greek_final_sigma_and_redacts_debug() {
        for (a, b) in [
            ("AΣ", "Aσ"),
            ("AΣ.123", "Aσ.123"),
            ("AΣ/file.txt", "Aσ/file.txt"),
            ("Οσ", "ΟΣ"),
            ("Отчет.txt", "отчет.txt"),
        ] {
            let ka = ZeroizedPathKey::from_ntfs_path(a);
            let kb = ZeroizedPathKey::from_ntfs_path(b);
            assert_eq!(ka, kb, "NTFS case-fold mismatch for pair ({a:?}, {b:?})");
            assert_eq!(format!("{ka:?}"), "ZeroizedPathKey([REDACTED])");
        }

        #[cfg(windows)]
        {
            #[link(name = "kernel32")]
            extern "system" {
                fn CompareStringOrdinal(
                    lp_string1: *const u16,
                    cch_count1: i32,
                    lp_string2: *const u16,
                    cch_count2: i32,
                    b_ignore_case: i32,
                ) -> i32;
            }
            const CSTR_EQUAL: i32 = 2;

            // Verify 1-to-1 match with Windows `CompareStringOrdinal(..., TRUE)` across BMP.
            for cp in 1u32..=0xFFFF {
                if (0xD800..=0xDFFF).contains(&cp) {
                    continue;
                }
                let Some(ch) = char::from_u32(cp) else {
                    continue;
                };
                let mut s = [0u8; 4];
                let ch_str = ch.encode_utf8(&mut s);
                let folded = ntfs_case_fold_zeroizing(ch_str);
                let u1 = [u16::try_from(cp).expect("bmp u16")];
                let u2: Vec<u16> = folded.encode_utf16().collect();
                assert_eq!(u2.len(), 1, "BMP fold changed UTF-16 length for U+{cp:04X}");
                // SAFETY: Both slices have length 1 valid UTF-16 code units.
                let cmp = unsafe { CompareStringOrdinal(u1.as_ptr(), 1, u2.as_ptr(), 1, 1) };
                assert_eq!(
                    cmp, CSTR_EQUAL,
                    "LCMapStringEx vs CompareStringOrdinal mismatch at U+{cp:04X}"
                );
            }
        }
    }
}
