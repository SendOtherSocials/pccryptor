use std::ffi::c_void;
use std::io::{Read, Seek, SeekFrom};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use pccryptor_core::{
    ContentKind, LockedBytes, SecureRandomAccessReader, SecureSeekSource, SecureSubRangeReader,
};
use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE, RECT};
use windows_sys::Win32::Graphics::Gdi::{
    CreateSolidBrush, DeleteObject, FillRect, SetBkMode, SetBrushOrgEx, SetStretchBltMode,
    StretchDIBits, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HALFTONE, HDC, HFONT,
    RGBQUAD, SRCCOPY, TRANSPARENT,
};
use windows_sys::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_MULTITHREADED};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use zeroize::{Zeroize, Zeroizing};

use crate::dialogs::to_wide_null;
use crate::fluent_dib::ScrubbedDib;
use crate::i18n_gui::{active_lang, viewer_ui};
use crate::layout::{rect_h, rect_w, rect_xywh};
use crate::theme::{scale_px, ThemeResources};
use crate::viewer_security::{draw_zeroizing_single_line, encode_wide_null_zeroizing, TextHAlign};

type HResult = i32;

const S_OK: HResult = 0;
const E_NOINTERFACE: HResult = -2_147_467_262;
const E_POINTER: HResult = -2_147_467_261;
const E_FAIL: HResult = -2_147_467_259;
const E_INVALIDARG: HResult = -2_147_024_809;
const E_NOTIMPL: HResult = -2_147_467_263;

const MF_VERSION: u32 = (0x0002 << 16) | 0x0070;
/// `MFSTARTUP_LITE` (`MFSTARTUP_NOSOCKET`): initializes Media Foundation WITHOUT Winsock/sockets.
const MFSTARTUP_LITE: u32 = 1;

const MFBYTESTREAM_IS_READABLE: u32 = 0x0000_0001;
const MFBYTESTREAM_IS_SEEKABLE: u32 = 0x0000_0004;

const MF_SOURCE_READER_ALL_STREAMS: u32 = 0xFFFF_FFFE;
const MF_SOURCE_READER_ANY_STREAM: u32 = 0xFFFF_FFFE;
const MF_SOURCE_READER_MEDIASOURCE: u32 = 0xFFFF_FFFF;
const MF_SOURCE_READERF_ENDOFSTREAM: u32 = 0x0000_0002;
const MF_SOURCE_READERF_CURRENTMEDIATYPECHANGED: u32 = 0x0000_0020;

const VT_EMPTY: u16 = 0;
const VT_I8: u16 = 20;
const VT_UI8: u16 = 21;

const MAX_VIDEO_DIM: u32 = 8_192;
const MAX_VIDEO_FRAME_BYTES: usize = 128 * 1024 * 1024;
const DEFAULT_AUDIO_RING_SLOTS: usize = 4;
const WHDR_DONE: u32 = 0x0000_0001;
const WAVE_MAPPER: u32 = 0xFFFF_FFFF;
const WAVE_FORMAT_PCM: u16 = 1;
const TRANSPORT_BAR_LOGICAL_H: i32 = 64;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const GUID_NULL: Guid = Guid {
    data1: 0,
    data2: 0,
    data3: 0,
    data4: [0; 8],
};
const IID_IUNKNOWN: Guid = Guid {
    data1: 0x0000_0000,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};
const IID_IMFATTRIBUTES: Guid = Guid {
    data1: 0x2CD2_D921,
    data2: 0xC447,
    data3: 0x44A7,
    data4: [0xA1, 0x3C, 0x4A, 0xDA, 0xBF, 0xC2, 0x47, 0xE3],
};
const IID_IMFBYTESTREAM: Guid = Guid {
    data1: 0xAD4C_1B00,
    data2: 0x4BF7,
    data3: 0x422F,
    data4: [0x91, 0x75, 0x75, 0x66, 0x93, 0xD9, 0x13, 0x0D],
};
const MF_BYTESTREAM_ORIGIN_NAME: Guid = Guid {
    data1: 0xFC35_8288,
    data2: 0x3CB6,
    data3: 0x460C,
    data4: [0xA4, 0x24, 0xB6, 0x68, 0x12, 0x60, 0x37, 0x5A],
};
const MF_BYTESTREAM_CONTENT_TYPE: Guid = Guid {
    data1: 0xFC35_8289,
    data2: 0x3CB6,
    data3: 0x460C,
    data4: [0xA4, 0x24, 0xB6, 0x68, 0x12, 0x60, 0x37, 0x5A],
};
const MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING: Guid = Guid {
    data1: 0xFB39_4F3D,
    data2: 0xCCF1,
    data3: 0x42EE,
    data4: [0xBB, 0xB3, 0xF9, 0xB8, 0x45, 0xD5, 0x68, 0x1D],
};
const MF_MT_MAJOR_TYPE: Guid = Guid {
    data1: 0x48EB_A18E,
    data2: 0xF8C9,
    data3: 0x4687,
    data4: [0xBF, 0x11, 0x0A, 0x74, 0xC9, 0xF9, 0x6A, 0x8F],
};
const MF_MT_SUBTYPE: Guid = Guid {
    data1: 0xF7E3_4C9A,
    data2: 0x42E8,
    data3: 0x4714,
    data4: [0xB7, 0x4B, 0xCB, 0x29, 0xD7, 0x2C, 0x35, 0xE5],
};
const MF_MT_FRAME_SIZE: Guid = Guid {
    data1: 0x1652_C33D,
    data2: 0xD6B2,
    data3: 0x4012,
    data4: [0xB8, 0x34, 0x72, 0x03, 0x08, 0x49, 0xA3, 0x7D],
};
const MF_MT_DEFAULT_STRIDE: Guid = Guid {
    data1: 0x644B_4E48,
    data2: 0x1E02,
    data3: 0x4516,
    data4: [0xB0, 0xEB, 0xC0, 0x1C, 0xA9, 0xD4, 0x9A, 0xC6],
};
const MF_MT_AUDIO_NUM_CHANNELS: Guid = Guid {
    data1: 0x37E4_8BF5,
    data2: 0x645E,
    data3: 0x4C5B,
    data4: [0x89, 0xDE, 0xAD, 0xA9, 0xE2, 0x9B, 0x69, 0x6A],
};
const MF_MT_AUDIO_SAMPLES_PER_SECOND: Guid = Guid {
    data1: 0x5FAE_EAE7,
    data2: 0x0290,
    data3: 0x4C31,
    data4: [0x9E, 0x8A, 0xC5, 0x34, 0xF6, 0x8D, 0x9D, 0xBA],
};
const MF_MT_AUDIO_BITS_PER_SAMPLE: Guid = Guid {
    data1: 0xF2DE_B57F,
    data2: 0x40FA,
    data3: 0x4764,
    data4: [0xAA, 0x33, 0xED, 0x4F, 0x2D, 0x1F, 0xF6, 0x69],
};
const MF_PD_DURATION: Guid = Guid {
    data1: 0x6C99_0D33,
    data2: 0xBB8E,
    data3: 0x477A,
    data4: [0x85, 0x98, 0x0D, 0x5D, 0x96, 0xFC, 0xD8, 0x8A],
};
const MF_MEDIA_TYPE_VIDEO: Guid = Guid {
    data1: 0x7364_6976,
    data2: 0x0000,
    data3: 0x0010,
    data4: [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71],
};
const MF_MEDIA_TYPE_AUDIO: Guid = Guid {
    data1: 0x7364_7561,
    data2: 0x0000,
    data3: 0x0010,
    data4: [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71],
};
const MF_VIDEO_FORMAT_RGB32: Guid = Guid {
    data1: 0x0000_0016,
    data2: 0x0000,
    data3: 0x0010,
    data4: [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71],
};
const MF_AUDIO_FORMAT_PCM: Guid = Guid {
    data1: 0x0000_0001,
    data2: 0x0000,
    data3: 0x0010,
    data4: [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71],
};

#[repr(C)]
#[derive(Clone, Copy)]
struct PropVariant {
    vt: u16,
    w_reserved1: u16,
    w_reserved2: u16,
    w_reserved3: u16,
    val: u64,
    extra: u64,
}

impl PropVariant {
    const fn empty() -> Self {
        Self {
            vt: VT_EMPTY,
            w_reserved1: 0,
            w_reserved2: 0,
            w_reserved3: 0,
            val: 0,
            extra: 0,
        }
    }

    const fn from_i64(v: i64) -> Self {
        Self {
            vt: VT_I8,
            w_reserved1: 0,
            w_reserved2: 0,
            w_reserved3: 0,
            val: v.cast_unsigned(),
            extra: 0,
        }
    }
}

/// Supported deterministic playback speed presets (`0.5x .. 2.0x`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PlaybackSpeed {
    X0_50,
    X0_75,
    #[default]
    X1_00,
    X1_25,
    X1_50,
    X2_00,
}

impl PlaybackSpeed {
    /// Returns speed as an exact integer percentage (`50..=200`).
    #[must_use]
    pub const fn percent(self) -> u32 {
        match self {
            Self::X0_50 => 50,
            Self::X0_75 => 75,
            Self::X1_00 => 100,
            Self::X1_25 => 125,
            Self::X1_50 => 150,
            Self::X2_00 => 200,
        }
    }

    /// Cycles to the next playback speed preset (`0.5x -> 0.75x -> 1.0x -> 1.25x -> 1.5x -> 2.0x -> 0.5x`).
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::X0_50 => Self::X0_75,
            Self::X0_75 => Self::X1_00,
            Self::X1_00 => Self::X1_25,
            Self::X1_25 => Self::X1_50,
            Self::X1_50 => Self::X2_00,
            Self::X2_00 => Self::X0_50,
        }
    }

    /// Concise Russian UI label (`0.5x`, `1.0x`, `2.0x`).
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::X0_50 => "0.5x",
            Self::X0_75 => "0.75x",
            Self::X1_00 => "1.0x",
            Self::X1_25 => "1.25x",
            Self::X1_50 => "1.5x",
            Self::X2_00 => "2.0x",
        }
    }

    /// Converts an integer percentage back to the nearest preset.
    #[must_use]
    pub const fn from_percent(pct: u32) -> Self {
        match pct {
            0..=62 => Self::X0_50,
            63..=87 => Self::X0_75,
            88..=112 => Self::X1_00,
            113..=137 => Self::X1_25,
            138..=175 => Self::X1_50,
            _ => Self::X2_00,
        }
    }
}

/// Backing byte source kind for [`MediaStreamInfo`] and [`MediaPlayerSnapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MediaSourceKind {
    /// In-memory `VirtualLock` payload (e.g. media opened from inside an encrypted `.zip`).
    #[default]
    LockedMemory,
    /// Bounded (`<= 2 MiB` `VirtualLock`) streaming `SecureRandomAccessReader`.
    RandomAccess,
}

/// Decoded stream capability flags (`<= 3` bools for strict `L-04` clippy hygiene).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MediaStreamCaps {
    pub has_video: bool,
    pub has_audio: bool,
    pub virtual_locked: bool,
}

/// Static stream properties discovered via Windows Media Foundation `IMFSourceReader`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaStreamInfo {
    pub display_name: String,
    pub content_kind: ContentKind,
    pub caps: MediaStreamCaps,
    pub source_kind: MediaSourceKind,
    pub video_dims: (u32, u32),
    pub audio_sample_rate: u32,
    pub audio_channels: u16,
    pub duration_ms: u64,
}

impl Drop for MediaStreamInfo {
    fn drop(&mut self) {
        self.display_name.zeroize();
    }
}

/// Observable read-only playback state snapshot for UI rendering and live Win32 tests.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MediaPlayerSnapshot {
    pub loaded: bool,
    pub playing: bool,
    pub muted: bool,
    pub caps: MediaStreamCaps,
    pub source_kind: MediaSourceKind,
    pub video_dims: (u32, u32),
    pub video_frame_bytes: usize,
    pub video_frames_decoded: u64,
    pub audio_samples_decoded: u64,
    pub position_ms: u64,
    pub duration_ms: u64,
    pub volume_pct: u8,
    pub speed: PlaybackSpeed,
}

impl MediaPlayerSnapshot {
    /// Returns `true` when backed by streaming `SecureRandomAccessReader` (`<= 2 MiB` window).
    #[must_use]
    pub const fn is_streaming_random_access(&self) -> bool {
        matches!(self.source_kind, MediaSourceKind::RandomAccess)
    }
}

/// Underlying zero-trace byte source fed into custom COM `IMFByteStream`.
pub enum SecureMediaInput {
    /// Bounded (`<= 2 MiB` `VirtualLock`) streaming decryptor over `Threefish-1024`.
    RandomAccess(SecureRandomAccessReader),
    /// Direct zero-copy Store sub-range inside a seekable `ZIP`/`ZIP64`/`.tar` container
    /// (`<= 2 MiB` `VirtualLock` sliding window when backed by `TFS2`/`TFS1`, `0` full-RAM decode).
    SubRange(SecureSubRangeReader<SecureSeekSource>),
    /// In-memory `VirtualLock` payload (used for compressed media opened inside encrypted archives).
    LockedMemory(LockedBytes),
}

enum MediaSourceInner {
    RandomAccess(SecureRandomAccessReader),
    SubRange(SecureSubRangeReader<SecureSeekSource>),
    LockedMemory { data: LockedBytes, pos: u64 },
}

struct SecureMediaSource {
    inner: MediaSourceInner,
    len: u64,
    wiped: bool,
    aborted: Arc<AtomicBool>,
}

impl SecureMediaSource {
    fn from_input(input: SecureMediaInput, aborted: Arc<AtomicBool>) -> Self {
        match input {
            SecureMediaInput::RandomAccess(reader) => {
                let len = reader.original_size();
                Self {
                    inner: MediaSourceInner::RandomAccess(reader),
                    len,
                    wiped: false,
                    aborted,
                }
            }
            SecureMediaInput::SubRange(sub) => {
                let len = sub.len();
                Self {
                    inner: MediaSourceInner::SubRange(sub),
                    len,
                    wiped: false,
                    aborted,
                }
            }
            SecureMediaInput::LockedMemory(bytes) => {
                let len = bytes.len() as u64;
                Self {
                    inner: MediaSourceInner::LockedMemory {
                        data: bytes,
                        pos: 0,
                    },
                    len,
                    wiped: false,
                    aborted,
                }
            }
        }
    }

    fn check_not_aborted_or_wiped(&mut self) -> Result<(), HResult> {
        if self.aborted.load(Ordering::Acquire) {
            self.wipe();
            return Err(E_FAIL);
        }
        if self.wiped {
            return Err(E_FAIL);
        }
        Ok(())
    }

    const fn length(&self) -> u64 {
        self.len
    }

    fn current_position(&mut self) -> u64 {
        if self.wiped {
            return 0;
        }
        match &mut self.inner {
            MediaSourceInner::RandomAccess(r) => r.stream_position().unwrap_or(0),
            MediaSourceInner::SubRange(sr) => sr.stream_position().unwrap_or(0),
            MediaSourceInner::LockedMemory { pos, .. } => *pos,
        }
    }

    fn seek_to(&mut self, pos: u64) -> Result<u64, HResult> {
        self.check_not_aborted_or_wiped()?;
        let clamped = pos.min(self.len);
        match &mut self.inner {
            MediaSourceInner::RandomAccess(r) => {
                r.seek(SeekFrom::Start(clamped)).map_err(|_| E_FAIL)
            }
            MediaSourceInner::SubRange(sr) => sr.seek(SeekFrom::Start(clamped)).map_err(|_| E_FAIL),
            MediaSourceInner::LockedMemory { pos: p, .. } => {
                *p = clamped;
                Ok(*p)
            }
        }
    }

    fn seek_relative(&mut self, delta: i64) -> Result<u64, HResult> {
        let cur = i128::from(self.current_position());
        let next = cur + i128::from(delta);
        if next < 0 {
            return Err(E_INVALIDARG);
        }
        let target = u64::try_from(next).map_err(|_| E_INVALIDARG)?;
        self.seek_to(target)
    }

    fn read_bytes(&mut self, out: &mut [u8]) -> Result<u32, HResult> {
        self.check_not_aborted_or_wiped()?;
        if out.is_empty() {
            return Ok(0);
        }
        match &mut self.inner {
            MediaSourceInner::RandomAccess(r) => read_stream_full(r, out),
            MediaSourceInner::SubRange(sr) => read_stream_full(sr, out),
            MediaSourceInner::LockedMemory { data, pos } => {
                let cur = usize::try_from(*pos).unwrap_or(data.len());
                if cur >= data.len() {
                    return Ok(0);
                }
                let avail = data.len() - cur;
                let take = avail.min(out.len());
                if let (Some(src), Some(dst)) =
                    (data.as_bytes().get(cur..cur + take), out.get_mut(..take))
                {
                    dst.copy_from_slice(src);
                    *pos = pos.saturating_add(take as u64);
                    u32::try_from(take).map_err(|_| E_FAIL)
                } else {
                    Err(E_FAIL)
                }
            }
        }
    }

    fn wipe(&mut self) {
        self.wiped = true;
        match &mut self.inner {
            MediaSourceInner::RandomAccess(r) => r.wipe(),
            MediaSourceInner::SubRange(sr) => sr.wipe(),
            MediaSourceInner::LockedMemory { data, pos } => {
                data.zeroize_in_place();
                *pos = 0;
            }
        }
    }
}

fn read_stream_full<R: Read>(r: &mut R, out: &mut [u8]) -> Result<u32, HResult> {
    let mut total = 0usize;
    while total < out.len() {
        let Some(dst) = out.get_mut(total..) else {
            break;
        };
        let got = r.read(dst).map_err(|_| E_FAIL)?;
        if got == 0 {
            break;
        }
        total += got;
    }
    u32::try_from(total).map_err(|_| E_FAIL)
}

impl Drop for SecureMediaSource {
    fn drop(&mut self) {
        self.wipe();
    }
}

// ---------------------------------------------------------------------------
// Dynamic Windows Media Foundation & ole32 loaders (0 static network DLLs)
// ---------------------------------------------------------------------------

type MfStartupFn = unsafe extern "system" fn(u32, u32) -> HResult;
type MfShutdownFn = unsafe extern "system" fn() -> HResult;
type MfCreateAttributesFn = unsafe extern "system" fn(*mut *mut c_void, u32) -> HResult;
type MfCreateMediaTypeFn = unsafe extern "system" fn(*mut *mut c_void) -> HResult;
type MfCreateAsyncResultFn =
    unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void, *mut *mut c_void) -> HResult;
type MfInvokeCallbackFn = unsafe extern "system" fn(*mut c_void) -> HResult;
type MfCreateSourceReaderFromByteStreamFn =
    unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> HResult;
type PropVariantClearFn = unsafe extern "system" fn(*mut PropVariant) -> HResult;

struct MfApi {
    mfplat: HMODULE,
    mfreadwrite: HMODULE,
    ole32: HMODULE,
    startup: MfStartupFn,
    shutdown: MfShutdownFn,
    create_attributes: MfCreateAttributesFn,
    create_media_type: MfCreateMediaTypeFn,
    create_async_result: MfCreateAsyncResultFn,
    invoke_callback: MfInvokeCallbackFn,
    create_source_reader: MfCreateSourceReaderFromByteStreamFn,
    prop_variant_clear: PropVariantClearFn,
}

fn load_dll(name: &str) -> Option<HMODULE> {
    let wide = to_wide_null(name);
    // SAFETY: Loads standard Windows system DLL strictly from System32
    // (`LOAD_LIBRARY_SEARCH_SYSTEM32`) to prevent CWE-427 portable-dir DLL hijacking.
    let h = unsafe { LoadLibraryExW(wide.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    // KB-14I-01: Harden any `LdrpThreadPool` (`SKIP_THREAD_ATTACH`) workers spawned by `LoadLibraryExW`.
    let _ = pccryptor_core::sweep_process_threads_dacl();
    if h.is_null() {
        None
    } else {
        Some(h)
    }
}

fn load_sym(module: HMODULE, name_nul: &[u8]) -> Option<*const c_void> {
    // SAFETY: `name_nul` is a NUL-terminated ASCII export name.
    let fp = unsafe { GetProcAddress(module, name_nul.as_ptr()) }?;
    Some(fp as *const c_void)
}

fn free_module_if_set(module: HMODULE) {
    if !module.is_null() {
        // SAFETY: Releases loaded DLL handle.
        unsafe {
            let _ = FreeLibrary(module);
        }
    }
}

impl MfApi {
    fn load() -> Result<Self, String> {
        let lang = active_lang();
        let Some(mfplat) = load_dll("mfplat.dll") else {
            return Err(String::from(viewer_ui::mf_err_no_mfplat(lang)));
        };
        let Some(mfreadwrite) = load_dll("mfreadwrite.dll") else {
            free_module_if_set(mfplat);
            return Err(String::from(viewer_ui::mf_err_no_mfreadwrite(lang)));
        };
        let Some(ole32) = load_dll("ole32.dll") else {
            free_module_if_set(mfreadwrite);
            free_module_if_set(mfplat);
            return Err(String::from(viewer_ui::mf_err_no_ole32(lang)));
        };

        let resolved = (
            load_sym(mfplat, b"MFStartup\0"),
            load_sym(mfplat, b"MFShutdown\0"),
            load_sym(mfplat, b"MFCreateAttributes\0"),
            load_sym(mfplat, b"MFCreateMediaType\0"),
            load_sym(mfplat, b"MFCreateAsyncResult\0"),
            load_sym(mfplat, b"MFInvokeCallback\0"),
            load_sym(mfreadwrite, b"MFCreateSourceReaderFromByteStream\0"),
            load_sym(ole32, b"PropVariantClear\0"),
        );

        let (
            Some(p_start),
            Some(p_shut),
            Some(p_attrs),
            Some(p_mt),
            Some(p_ares),
            Some(p_inv),
            Some(p_sr),
            Some(p_pvc),
        ) = resolved
        else {
            free_module_if_set(ole32);
            free_module_if_set(mfreadwrite);
            free_module_if_set(mfplat);
            return Err(String::from(viewer_ui::mf_err_missing_exports(lang)));
        };

        // SAFETY: All symbols were resolved by exact Win32 ABI export names.
        unsafe {
            Ok(Self {
                mfplat,
                mfreadwrite,
                ole32,
                startup: core::mem::transmute::<*const c_void, MfStartupFn>(p_start),
                shutdown: core::mem::transmute::<*const c_void, MfShutdownFn>(p_shut),
                create_attributes: core::mem::transmute::<*const c_void, MfCreateAttributesFn>(
                    p_attrs,
                ),
                create_media_type: core::mem::transmute::<*const c_void, MfCreateMediaTypeFn>(p_mt),
                create_async_result: core::mem::transmute::<*const c_void, MfCreateAsyncResultFn>(
                    p_ares,
                ),
                invoke_callback: core::mem::transmute::<*const c_void, MfInvokeCallbackFn>(p_inv),
                create_source_reader: core::mem::transmute::<
                    *const c_void,
                    MfCreateSourceReaderFromByteStreamFn,
                >(p_sr),
                prop_variant_clear: core::mem::transmute::<*const c_void, PropVariantClearFn>(
                    p_pvc,
                ),
            })
        }
    }
}

impl Drop for MfApi {
    fn drop(&mut self) {
        free_module_if_set(self.ole32);
        free_module_if_set(self.mfreadwrite);
        free_module_if_set(self.mfplat);
        self.ole32 = ptr::null_mut();
        self.mfreadwrite = ptr::null_mut();
        self.mfplat = ptr::null_mut();
    }
}

struct ComPtr(*mut c_void);

impl ComPtr {
    const fn as_raw(&self) -> *mut c_void {
        self.0
    }

    /// # Safety
    /// Caller guarantees `self.0` is a valid non-null COM pointer whose vtable has at least `index + 1` slots.
    unsafe fn vtable_slot(&self, index: usize) -> *const c_void {
        // SAFETY: Caller guarantees `self.0` is a valid non-null COM interface pointer.
        unsafe {
            let vtbl = *(self.0.cast::<*const *const c_void>());
            *vtbl.add(index)
        }
    }
}

impl Drop for ComPtr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Slot 2 of any COM vtable is `IUnknown::Release`.
            unsafe {
                let release_fn: unsafe extern "system" fn(*mut c_void) -> u32 =
                    core::mem::transmute(self.vtable_slot(2));
                let _ = release_fn(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

// ---------------------------------------------------------------------------
// IMFAttributes / IMFMediaType / IMFSourceReader / IMFSample / IMFMediaBuffer
// ---------------------------------------------------------------------------

fn attrs_set_uint32(attrs: &ComPtr, key: &Guid, val: u32) -> HResult {
    // SAFETY: `IMFAttributes::SetUINT32` is slot 21.
    unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *const Guid, u32) -> HResult =
            core::mem::transmute(attrs.vtable_slot(21));
        f(attrs.as_raw(), ptr::from_ref(key), val)
    }
}

fn attrs_set_guid(attrs: &ComPtr, key: &Guid, val: &Guid) -> HResult {
    // SAFETY: `IMFAttributes::SetGUID` is slot 24.
    unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *const Guid, *const Guid) -> HResult =
            core::mem::transmute(attrs.vtable_slot(24));
        f(attrs.as_raw(), ptr::from_ref(key), ptr::from_ref(val))
    }
}

fn attrs_set_string(attrs: &ComPtr, key: &Guid, val: &str) -> HResult {
    let wide = encode_wide_null_zeroizing(val);
    // SAFETY: `IMFAttributes::SetString` is slot 25.
    unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *const Guid, *const u16) -> HResult =
            core::mem::transmute(attrs.vtable_slot(25));
        f(attrs.as_raw(), ptr::from_ref(key), wide.as_ptr())
    }
}

fn attrs_get_uint32(attrs: &ComPtr, key: &Guid) -> Option<u32> {
    let mut out = 0u32;
    // SAFETY: `IMFAttributes::GetUINT32` is slot 7.
    let hr = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *const Guid, *mut u32) -> HResult =
            core::mem::transmute(attrs.vtable_slot(7));
        f(attrs.as_raw(), ptr::from_ref(key), ptr::from_mut(&mut out))
    };
    if hr >= 0 {
        Some(out)
    } else {
        None
    }
}

fn attrs_get_uint64(attrs: &ComPtr, key: &Guid) -> Option<u64> {
    let mut out = 0u64;
    // SAFETY: `IMFAttributes::GetUINT64` is slot 8.
    let hr = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *const Guid, *mut u64) -> HResult =
            core::mem::transmute(attrs.vtable_slot(8));
        f(attrs.as_raw(), ptr::from_ref(key), ptr::from_mut(&mut out))
    };
    if hr >= 0 {
        Some(out)
    } else {
        None
    }
}

fn attrs_get_guid(attrs: &ComPtr, key: &Guid) -> Option<Guid> {
    let mut out = GUID_NULL;
    // SAFETY: `IMFAttributes::GetGUID` is slot 10.
    let hr = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *const Guid, *mut Guid) -> HResult =
            core::mem::transmute(attrs.vtable_slot(10));
        f(attrs.as_raw(), ptr::from_ref(key), ptr::from_mut(&mut out))
    };
    if hr >= 0 {
        Some(out)
    } else {
        None
    }
}

fn sr_set_stream_selection(sr: &ComPtr, stream_idx: u32, selected: bool) -> HResult {
    // SAFETY: `IMFSourceReader::SetStreamSelection` is slot 4.
    unsafe {
        let f: unsafe extern "system" fn(*mut c_void, u32, i32) -> HResult =
            core::mem::transmute(sr.vtable_slot(4));
        f(sr.as_raw(), stream_idx, i32::from(selected))
    }
}

fn sr_get_native_media_type(sr: &ComPtr, stream_idx: u32, mt_idx: u32) -> Option<ComPtr> {
    let mut out: *mut c_void = ptr::null_mut();
    // SAFETY: `IMFSourceReader::GetNativeMediaType` is slot 5.
    let hr = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> HResult =
            core::mem::transmute(sr.vtable_slot(5));
        f(sr.as_raw(), stream_idx, mt_idx, ptr::from_mut(&mut out))
    };
    if hr >= 0 && !out.is_null() {
        Some(ComPtr(out))
    } else {
        None
    }
}

fn sr_get_current_media_type(sr: &ComPtr, stream_idx: u32) -> Option<ComPtr> {
    let mut out: *mut c_void = ptr::null_mut();
    // SAFETY: `IMFSourceReader::GetCurrentMediaType` is slot 6.
    let hr = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HResult =
            core::mem::transmute(sr.vtable_slot(6));
        f(sr.as_raw(), stream_idx, ptr::from_mut(&mut out))
    };
    if hr >= 0 && !out.is_null() {
        Some(ComPtr(out))
    } else {
        None
    }
}

fn sr_set_current_media_type(sr: &ComPtr, stream_idx: u32, media_type: &ComPtr) -> HResult {
    // SAFETY: `IMFSourceReader::SetCurrentMediaType` is slot 7.
    unsafe {
        let f: unsafe extern "system" fn(*mut c_void, u32, *mut u32, *mut c_void) -> HResult =
            core::mem::transmute(sr.vtable_slot(7));
        f(
            sr.as_raw(),
            stream_idx,
            ptr::null_mut(),
            media_type.as_raw(),
        )
    }
}

fn sr_set_current_position(sr: &ComPtr, pos_100ns: i64) -> HResult {
    let pv = PropVariant::from_i64(pos_100ns.max(0));
    // SAFETY: `IMFSourceReader::SetCurrentPosition` is slot 8.
    unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *const Guid, *const PropVariant) -> HResult =
            core::mem::transmute(sr.vtable_slot(8));
        f(sr.as_raw(), ptr::from_ref(&GUID_NULL), ptr::from_ref(&pv))
    }
}

/// RAII guard for decoded Media Foundation `IMFSample` pointers (`KB-12-02`).
///
/// Guarantees that every `IMFMediaBuffer` inside the sample is locked, volatile-zeroized, and
/// unlocked strictly before `IUnknown::Release()` on ANY exit path (including Privacy Curtain
/// `PauseAndWipe`, Panic Close `Shutdown`, `SeekMs`, stale `seek_gen`, or `ENDOFSTREAM`).
struct ScrubbedMfSample {
    sample: ComPtr,
    scrubbed: bool,
}

impl ScrubbedMfSample {
    const fn new(sample: ComPtr) -> Self {
        Self {
            sample,
            scrubbed: false,
        }
    }

    const fn mark_scrubbed(&mut self) {
        self.scrubbed = true;
    }
}

impl Drop for ScrubbedMfSample {
    fn drop(&mut self) {
        if !self.scrubbed {
            scrub_mf_sample_buffers(&self.sample);
            self.scrubbed = true;
        }
    }
}

struct ReadSampleOut {
    actual_stream: u32,
    flags: u32,
    timestamp_100ns: i64,
    sample: Option<ScrubbedMfSample>,
}

fn sr_read_sample(sr: &ComPtr, stream_idx: u32) -> Result<ReadSampleOut, HResult> {
    let mut actual_stream = 0u32;
    let mut flags = 0u32;
    let mut timestamp = 0i64;
    let mut sample: *mut c_void = ptr::null_mut();
    // SAFETY: `IMFSourceReader::ReadSample` is slot 9.
    let hr = unsafe {
        let f: unsafe extern "system" fn(
            *mut c_void,
            u32,
            u32,
            *mut u32,
            *mut u32,
            *mut i64,
            *mut *mut c_void,
        ) -> HResult = core::mem::transmute(sr.vtable_slot(9));
        f(
            sr.as_raw(),
            stream_idx,
            0,
            ptr::from_mut(&mut actual_stream),
            ptr::from_mut(&mut flags),
            ptr::from_mut(&mut timestamp),
            ptr::from_mut(&mut sample),
        )
    };
    if hr < 0 {
        return Err(hr);
    }
    Ok(ReadSampleOut {
        actual_stream,
        flags,
        timestamp_100ns: timestamp,
        sample: if sample.is_null() {
            None
        } else {
            Some(ScrubbedMfSample::new(ComPtr(sample)))
        },
    })
}

fn sr_flush(sr: &ComPtr, stream_idx: u32) -> HResult {
    // SAFETY: `IMFSourceReader::Flush` is slot 10.
    unsafe {
        let f: unsafe extern "system" fn(*mut c_void, u32) -> HResult =
            core::mem::transmute(sr.vtable_slot(10));
        f(sr.as_raw(), stream_idx)
    }
}

fn sr_get_duration_ms(api: &MfApi, sr: &ComPtr) -> u64 {
    let mut pv = PropVariant::empty();
    // SAFETY: `IMFSourceReader::GetPresentationAttribute` is slot 12.
    let hr = unsafe {
        let f: unsafe extern "system" fn(
            *mut c_void,
            u32,
            *const Guid,
            *mut PropVariant,
        ) -> HResult = core::mem::transmute(sr.vtable_slot(12));
        f(
            sr.as_raw(),
            MF_SOURCE_READER_MEDIASOURCE,
            ptr::from_ref(&MF_PD_DURATION),
            ptr::from_mut(&mut pv),
        )
    };
    let duration_ms = if hr >= 0 && (pv.vt == VT_UI8 || pv.vt == VT_I8) {
        pv.val / 10_000
    } else {
        0
    };
    // SAFETY: Clears returned `PROPVARIANT` regardless of type.
    unsafe {
        let _ = (api.prop_variant_clear)(ptr::from_mut(&mut pv));
    }
    duration_ms
}

fn lock_copy_and_zeroize_media_buffer(
    buf: &ComPtr,
    out: Option<&mut Zeroizing<Vec<u8>>>,
    max_copy_bytes: usize,
) -> Result<(), HResult> {
    let mut data_ptr: *mut u8 = ptr::null_mut();
    let mut max_len = u32::MAX;
    let mut cur_len = 0u32;
    // SAFETY: `IMFMediaBuffer::Lock` is slot 3.
    let hr_lock = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *mut *mut u8, *mut u32, *mut u32) -> HResult =
            core::mem::transmute(buf.vtable_slot(3));
        f(
            buf.as_raw(),
            ptr::from_mut(&mut data_ptr),
            ptr::from_mut(&mut max_len),
            ptr::from_mut(&mut cur_len),
        )
    };
    if hr_lock < 0 {
        return Err(hr_lock);
    }
    if data_ptr.is_null() {
        // Balance a successful `Lock()` even on malformed null `ppbBuffer` (`EXT-P2-07`).
        // SAFETY: `IMFMediaBuffer::Unlock` is slot 4.
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void) -> HResult =
                core::mem::transmute(buf.vtable_slot(4));
            let _ = f(buf.as_raw());
        }
        return Err(E_FAIL);
    }

    // Unconditionally clamp `cur_len` to `max_len` strictly BEFORE any read/copy or zeroize
    // (`KB-12-02`, `EXT-P2-07`): initializing `max_len = u32::MAX` honors full `cur_len` if a
    // provider ignores `pcbMaxLength`, while clamping to `0` if it explicitly reports `max_len = 0`.
    let effective_u32 = cur_len.min(max_len);
    let effective_len = usize::try_from(effective_u32).unwrap_or(0);

    if let Some(dst) = out {
        let copy_len = effective_len.min(max_copy_bytes);
        if copy_len > 0 {
            if dst.is_empty() {
                dst.resize(copy_len, 0);
                // SAFETY: `data_ptr` is locked for at least `effective_len >= copy_len` readable bytes.
                unsafe {
                    ptr::copy_nonoverlapping(data_ptr, dst.as_mut_ptr(), copy_len);
                }
            } else {
                // SAFETY: `data_ptr` is locked for at least `effective_len >= copy_len` readable bytes.
                let src = unsafe { core::slice::from_raw_parts(data_ptr, copy_len) };
                dst.extend_from_slice(src);
            }
        }
    }

    if effective_len > 0 {
        // SAFETY: `data_ptr` remains locked for `effective_len` writable bytes; volatile-zero
        // decoded RGB32/PCM payload strictly BEFORE `IMFMediaBuffer::Unlock()` (`EXT-FINAL-10` / `KB-12-02`).
        unsafe {
            core::slice::from_raw_parts_mut(data_ptr, effective_len).zeroize();
        }
    }

    // SAFETY: `IMFMediaBuffer::Unlock` is slot 4.
    unsafe {
        let f: unsafe extern "system" fn(*mut c_void) -> HResult =
            core::mem::transmute(buf.vtable_slot(4));
        let _ = f(buf.as_raw());
    }
    Ok(())
}

fn sample_get_buffer_count(sample: &ComPtr) -> Option<u32> {
    // SAFETY: `IMFSample::GetBufferCount` is slot 39 and `GetBufferByIndex` is slot 40.
    unsafe {
        let slot_cnt = sample.vtable_slot(39);
        let slot_get = sample.vtable_slot(40);
        if slot_cnt.is_null() || slot_get.is_null() {
            return None;
        }
        let mut count = 0u32;
        let f: unsafe extern "system" fn(*mut c_void, *mut u32) -> HResult =
            core::mem::transmute(slot_cnt);
        let hr = f(sample.as_raw(), ptr::from_mut(&mut count));
        if hr >= 0 {
            Some(count)
        } else {
            None
        }
    }
}

fn sample_get_buffer_by_index(sample: &ComPtr, idx: u32) -> Result<ComPtr, HResult> {
    let mut buf_raw: *mut c_void = ptr::null_mut();
    // SAFETY: `IMFSample::GetBufferByIndex` is slot 40.
    let hr = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HResult =
            core::mem::transmute(sample.vtable_slot(40));
        f(sample.as_raw(), idx, ptr::from_mut(&mut buf_raw))
    };
    if hr < 0 || buf_raw.is_null() {
        return Err(if hr < 0 { hr } else { E_FAIL });
    }
    Ok(ComPtr(buf_raw))
}

fn scrub_mf_sample_buffers(sample: &ComPtr) {
    if let Some(count) = sample_get_buffer_count(sample) {
        for idx in 0..count {
            if let Ok(buf) = sample_get_buffer_by_index(sample, idx) {
                let _ = lock_copy_and_zeroize_media_buffer(&buf, None, 0);
            }
        }
        return;
    }
    let mut buf_raw: *mut c_void = ptr::null_mut();
    // SAFETY: Fallback to `IMFSample::ConvertToContiguousBuffer` (slot 41) when slots 39/40 unavailable.
    let hr = unsafe {
        let slot = sample.vtable_slot(41);
        if slot.is_null() {
            return;
        }
        let f: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult =
            core::mem::transmute(slot);
        f(sample.as_raw(), ptr::from_mut(&mut buf_raw))
    };
    if hr >= 0 && !buf_raw.is_null() {
        let buf = ComPtr(buf_raw);
        let _ = lock_copy_and_zeroize_media_buffer(&buf, None, 0);
    }
}

fn media_buffer_effective_len(buf: &ComPtr) -> usize {
    // SAFETY: `IMFMediaBuffer::GetCurrentLength` is slot 5 and `GetMaxLength` is slot 7.
    unsafe {
        let slot_cur = buf.vtable_slot(5);
        if slot_cur.is_null() {
            return 0;
        }
        let mut cur_len = 0u32;
        let f_cur: unsafe extern "system" fn(*mut c_void, *mut u32) -> HResult =
            core::mem::transmute(slot_cur);
        if f_cur(buf.as_raw(), ptr::from_mut(&mut cur_len)) < 0 {
            return 0;
        }
        let slot_max = buf.vtable_slot(7);
        if !slot_max.is_null() {
            let mut max_len = u32::MAX;
            let f_max: unsafe extern "system" fn(*mut c_void, *mut u32) -> HResult =
                core::mem::transmute(slot_max);
            if f_max(buf.as_raw(), ptr::from_mut(&mut max_len)) >= 0 {
                cur_len = cur_len.min(max_len);
            }
        }
        usize::try_from(cur_len).unwrap_or(0)
    }
}

fn sample_copy_to_zeroizing(
    sample: &mut ScrubbedMfSample,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, HResult> {
    if let Some(count) = sample_get_buffer_count(&sample.sample) {
        let count_usize = usize::try_from(count).unwrap_or(0);
        let mut bufs: Vec<ComPtr> = Vec::with_capacity(count_usize.min(64));
        let mut total_len = 0usize;
        let mut first_err: Option<HResult> = None;
        for idx in 0..count {
            match sample_get_buffer_by_index(&sample.sample, idx) {
                Ok(buf) => {
                    total_len = total_len.saturating_add(media_buffer_effective_len(&buf));
                    bufs.push(buf);
                }
                Err(hr) => {
                    if first_err.is_none() {
                        first_err = Some(hr);
                    }
                }
            }
        }
        // CRT6-L10: Pre-size `Zeroizing<Vec<u8>>` to summed buffer lengths (capped at `max_bytes`)
        // so multi-buffer `IMFSample` copies avoid intermediate heap reallocations.
        let mut out = Zeroizing::new(Vec::with_capacity(total_len.min(max_bytes)));
        for buf in &bufs {
            let rem = max_bytes.saturating_sub(out.len());
            if let Err(hr) = lock_copy_and_zeroize_media_buffer(buf, Some(&mut out), rem) {
                if first_err.is_none() {
                    first_err = Some(hr);
                }
            }
        }
        sample.mark_scrubbed();
        return first_err.map_or_else(|| Ok(out), Err);
    }

    let mut buf_raw: *mut c_void = ptr::null_mut();
    // SAFETY: `IMFSample::ConvertToContiguousBuffer` is slot 41.
    let hr = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult =
            core::mem::transmute(sample.sample.vtable_slot(41));
        f(sample.sample.as_raw(), ptr::from_mut(&mut buf_raw))
    };
    if hr < 0 || buf_raw.is_null() {
        return Err(if hr < 0 { hr } else { E_FAIL });
    }
    let buf = ComPtr(buf_raw);
    let mut out = Zeroizing::new(Vec::new());
    let res = lock_copy_and_zeroize_media_buffer(&buf, Some(&mut out), max_bytes);
    sample.mark_scrubbed();
    res.map(|()| out)
}

// ---------------------------------------------------------------------------
// Custom Win32 COM `IMFByteStream` backed directly by `SecureMediaSource`
// ---------------------------------------------------------------------------

#[repr(C)]
struct IUnknownVtbl {
    query_interface:
        unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HResult,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

#[repr(C)]
struct ReadTokenCom {
    vtbl: *const IUnknownVtbl,
    refs: AtomicU32,
    bytes_read: u32,
}

static READ_TOKEN_VTBL: IUnknownVtbl = IUnknownVtbl {
    query_interface: read_token_qi,
    add_ref: read_token_add_ref,
    release: read_token_release,
};

/// # Safety
/// COM `IUnknown::QueryInterface` callback; `this` must be a live `ReadTokenCom` pointer.
unsafe extern "system" fn read_token_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> HResult {
    if ppv.is_null() {
        return E_POINTER;
    }
    // SAFETY: Caller provides valid `riid` and `ppv`.
    unsafe {
        *ppv = ptr::null_mut();
        if !riid.is_null() && *riid == IID_IUNKNOWN {
            *ppv = this;
            let _ = read_token_add_ref(this);
            return S_OK;
        }
    }
    E_NOINTERFACE
}

/// # Safety
/// COM `IUnknown::AddRef` callback; `this` must be a live `ReadTokenCom` pointer.
unsafe extern "system" fn read_token_add_ref(this: *mut c_void) -> u32 {
    // SAFETY: `this` points to a live `ReadTokenCom`.
    let tok = unsafe { &*this.cast::<ReadTokenCom>() };
    tok.refs.fetch_add(1, Ordering::Relaxed) + 1
}

/// # Safety
/// COM `IUnknown::Release` callback; `this` must be a live `ReadTokenCom` allocated via `Box::into_raw`.
unsafe extern "system" fn read_token_release(this: *mut c_void) -> u32 {
    // SAFETY: `this` points to a live `ReadTokenCom` allocated via `Box::into_raw`.
    let prev = unsafe {
        (&*this.cast::<ReadTokenCom>())
            .refs
            .fetch_sub(1, Ordering::AcqRel)
    };
    if prev == 1 {
        // SAFETY: Last reference dropped; reclaim heap allocation.
        unsafe {
            drop(Box::from_raw(this.cast::<ReadTokenCom>()));
        }
        0
    } else {
        prev.saturating_sub(1)
    }
}

fn create_read_token(bytes_read: u32) -> ComPtr {
    let boxed = Box::new(ReadTokenCom {
        vtbl: ptr::addr_of!(READ_TOKEN_VTBL),
        refs: AtomicU32::new(1),
        bytes_read,
    });
    ComPtr(Box::into_raw(boxed).cast())
}

#[repr(C)]
struct ImfByteStreamVtbl {
    query_interface:
        unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HResult,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    get_capabilities: unsafe extern "system" fn(*mut c_void, *mut u32) -> HResult,
    get_length: unsafe extern "system" fn(*mut c_void, *mut u64) -> HResult,
    set_length: unsafe extern "system" fn(*mut c_void, u64) -> HResult,
    get_current_position: unsafe extern "system" fn(*mut c_void, *mut u64) -> HResult,
    set_current_position: unsafe extern "system" fn(*mut c_void, u64) -> HResult,
    is_end_of_stream: unsafe extern "system" fn(*mut c_void, *mut i32) -> HResult,
    read: unsafe extern "system" fn(*mut c_void, *mut u8, u32, *mut u32) -> HResult,
    begin_read:
        unsafe extern "system" fn(*mut c_void, *mut u8, u32, *mut c_void, *mut c_void) -> HResult,
    end_read: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut u32) -> HResult,
    write: unsafe extern "system" fn(*mut c_void, *const u8, u32, *mut u32) -> HResult,
    begin_write:
        unsafe extern "system" fn(*mut c_void, *const u8, u32, *mut c_void, *mut c_void) -> HResult,
    end_write: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut u32) -> HResult,
    seek: unsafe extern "system" fn(*mut c_void, u32, i64, u32, *mut u64) -> HResult,
    flush: unsafe extern "system" fn(*mut c_void) -> HResult,
    close: unsafe extern "system" fn(*mut c_void) -> HResult,
}

#[repr(C)]
struct ImfAttributesVtbl {
    query_interface:
        unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HResult,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    get_item: unsafe extern "system" fn(*mut c_void, *const Guid, *mut c_void) -> HResult,
    get_item_type: unsafe extern "system" fn(*mut c_void, *const Guid, *mut u32) -> HResult,
    compare_item:
        unsafe extern "system" fn(*mut c_void, *const Guid, *const c_void, *mut i32) -> HResult,
    compare: unsafe extern "system" fn(*mut c_void, *mut c_void, u32, *mut i32) -> HResult,
    get_uint32: unsafe extern "system" fn(*mut c_void, *const Guid, *mut u32) -> HResult,
    get_uint64: unsafe extern "system" fn(*mut c_void, *const Guid, *mut u64) -> HResult,
    get_double: unsafe extern "system" fn(*mut c_void, *const Guid, *mut f64) -> HResult,
    get_guid: unsafe extern "system" fn(*mut c_void, *const Guid, *mut Guid) -> HResult,
    get_string_length: unsafe extern "system" fn(*mut c_void, *const Guid, *mut u32) -> HResult,
    get_string:
        unsafe extern "system" fn(*mut c_void, *const Guid, *mut u16, u32, *mut u32) -> HResult,
    get_allocated_string:
        unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut u16, *mut u32) -> HResult,
    get_blob_size: unsafe extern "system" fn(*mut c_void, *const Guid, *mut u32) -> HResult,
    get_blob:
        unsafe extern "system" fn(*mut c_void, *const Guid, *mut u8, u32, *mut u32) -> HResult,
    get_allocated_blob:
        unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut u8, *mut u32) -> HResult,
    get_unknown: unsafe extern "system" fn(
        *mut c_void,
        *const Guid,
        *const Guid,
        *mut *mut c_void,
    ) -> HResult,
    set_item: unsafe extern "system" fn(*mut c_void, *const Guid, *const c_void) -> HResult,
    delete_item: unsafe extern "system" fn(*mut c_void, *const Guid) -> HResult,
    delete_all_items: unsafe extern "system" fn(*mut c_void) -> HResult,
    set_uint32: unsafe extern "system" fn(*mut c_void, *const Guid, u32) -> HResult,
    set_uint64: unsafe extern "system" fn(*mut c_void, *const Guid, u64) -> HResult,
    set_double: unsafe extern "system" fn(*mut c_void, *const Guid, f64) -> HResult,
    set_guid: unsafe extern "system" fn(*mut c_void, *const Guid, *const Guid) -> HResult,
    set_string: unsafe extern "system" fn(*mut c_void, *const Guid, *const u16) -> HResult,
    set_blob: unsafe extern "system" fn(*mut c_void, *const Guid, *const u8, u32) -> HResult,
    set_unknown: unsafe extern "system" fn(*mut c_void, *const Guid, *mut c_void) -> HResult,
    lock_store: unsafe extern "system" fn(*mut c_void) -> HResult,
    unlock_store: unsafe extern "system" fn(*mut c_void) -> HResult,
    get_count: unsafe extern "system" fn(*mut c_void, *mut u32) -> HResult,
    get_item_by_index:
        unsafe extern "system" fn(*mut c_void, u32, *mut Guid, *mut c_void) -> HResult,
    copy_all_items: unsafe extern "system" fn(*mut c_void, *mut c_void) -> HResult,
}

#[repr(C)]
struct SecureByteStreamCom {
    vtbl: *const ImfByteStreamVtbl,
    attrs_vtbl: *const ImfAttributesVtbl,
    refs: AtomicU32,
    source: Arc<Mutex<SecureMediaSource>>,
    attrs: ComPtr,
    create_async_result: MfCreateAsyncResultFn,
    invoke_callback: MfInvokeCallbackFn,
}

const _: () = assert!(
    core::mem::offset_of!(SecureByteStreamCom, attrs_vtbl) == core::mem::size_of::<usize>()
);

/// Recovers the outer `SecureByteStreamCom` pointer from an embedded `IMFAttributes` interface
/// pointer (`&obj.attrs_vtbl`) so COM `IUnknown` identity/refcounting strictly delegates to the
/// outer object (`EXT-FINAL-28`).
///
/// # Safety
/// `this_attrs` must point to the `attrs_vtbl` field of a live `SecureByteStreamCom`.
const unsafe fn outer_from_attrs_iface(this_attrs: *mut c_void) -> *mut SecureByteStreamCom {
    // SAFETY: Compile-time assert guarantees `attrs_vtbl` sits exactly one pointer-width after
    // `vtbl` at offset `size_of::<usize>()`, preserving full pointer alignment.
    unsafe {
        this_attrs
            .cast::<usize>()
            .sub(1)
            .cast::<SecureByteStreamCom>()
    }
}

/// # Safety
/// COM `IUnknown::QueryInterface` on embedded `IMFAttributes` sub-interface; delegates to outer.
unsafe extern "system" fn bs_attrs_qi(
    this_attrs: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> HResult {
    // SAFETY: Adjusts `this_attrs` back to outer `SecureByteStreamCom` and delegates QI.
    unsafe { bs_query_interface(outer_from_attrs_iface(this_attrs).cast(), riid, ppv) }
}

/// # Safety
/// COM `IUnknown::AddRef` on embedded `IMFAttributes` sub-interface; delegates to outer.
unsafe extern "system" fn bs_attrs_add_ref(this_attrs: *mut c_void) -> u32 {
    // SAFETY: Adjusts `this_attrs` back to outer `SecureByteStreamCom` and delegates AddRef.
    unsafe { bs_add_ref(outer_from_attrs_iface(this_attrs).cast()) }
}

/// # Safety
/// COM `IUnknown::Release` on embedded `IMFAttributes` sub-interface; delegates to outer.
unsafe extern "system" fn bs_attrs_release(this_attrs: *mut c_void) -> u32 {
    // SAFETY: Adjusts `this_attrs` back to outer `SecureByteStreamCom` and delegates Release.
    unsafe { bs_release(outer_from_attrs_iface(this_attrs).cast()) }
}

/// Helper macro generating delegating `IMFAttributes` vtable thunks (slots 3..=32) that forward
/// directly to `(*outer_from_attrs_iface(this_attrs)).attrs` while preserving outer COM identity.
macro_rules! delegate_mf_attr {
    ($fn_name:ident, $slot:literal $(, $arg:ident : $ty:ty)*) => {
        /// # Safety
        /// COM `IMFAttributes` delegate thunk; `this_attrs` must point to live `SecureByteStreamCom::attrs_vtbl`.
        unsafe extern "system" fn $fn_name(
            this_attrs: *mut c_void,
            $($arg: $ty),*
        ) -> HResult {
            // SAFETY: Recovers live outer object and forwards to inner `IMFAttributes` slot `$slot`.
            unsafe {
                let outer = &*outer_from_attrs_iface(this_attrs);
                if outer.attrs.as_raw().is_null() {
                    return E_FAIL;
                }
                let f: unsafe extern "system" fn(*mut c_void, $($ty),*) -> HResult =
                    core::mem::transmute(outer.attrs.vtable_slot($slot));
                f(outer.attrs.as_raw(), $($arg),*)
            }
        }
    };
}

delegate_mf_attr!(bs_attrs_get_item, 3, key: *const Guid, val: *mut c_void);
delegate_mf_attr!(bs_attrs_get_item_type, 4, key: *const Guid, ty: *mut u32);
delegate_mf_attr!(bs_attrs_compare_item, 5, key: *const Guid, val: *const c_void, res: *mut i32);
delegate_mf_attr!(bs_attrs_compare, 6, theirs: *mut c_void, match_ty: u32, res: *mut i32);
delegate_mf_attr!(bs_attrs_get_uint32, 7, key: *const Guid, out: *mut u32);
delegate_mf_attr!(bs_attrs_get_uint64, 8, key: *const Guid, out: *mut u64);
delegate_mf_attr!(bs_attrs_get_double, 9, key: *const Guid, out: *mut f64);
delegate_mf_attr!(bs_attrs_get_guid, 10, key: *const Guid, out: *mut Guid);
delegate_mf_attr!(bs_attrs_get_string_length, 11, key: *const Guid, out: *mut u32);
delegate_mf_attr!(bs_attrs_get_string, 12, key: *const Guid, buf: *mut u16, cap: u32, out_len: *mut u32);
delegate_mf_attr!(bs_attrs_get_allocated_string, 13, key: *const Guid, out_buf: *mut *mut u16, out_len: *mut u32);
delegate_mf_attr!(bs_attrs_get_blob_size, 14, key: *const Guid, out: *mut u32);
delegate_mf_attr!(bs_attrs_get_blob, 15, key: *const Guid, buf: *mut u8, cap: u32, out_len: *mut u32);
delegate_mf_attr!(bs_attrs_get_allocated_blob, 16, key: *const Guid, out_buf: *mut *mut u8, out_len: *mut u32);
delegate_mf_attr!(bs_attrs_get_unknown, 17, key: *const Guid, riid: *const Guid, ppv: *mut *mut c_void);
delegate_mf_attr!(bs_attrs_set_item, 18, key: *const Guid, val: *const c_void);
delegate_mf_attr!(bs_attrs_delete_item, 19, key: *const Guid);
delegate_mf_attr!(bs_attrs_delete_all_items, 20);
delegate_mf_attr!(bs_attrs_set_uint32, 21, key: *const Guid, val: u32);
delegate_mf_attr!(bs_attrs_set_uint64, 22, key: *const Guid, val: u64);
delegate_mf_attr!(bs_attrs_set_double, 23, key: *const Guid, val: f64);
delegate_mf_attr!(bs_attrs_set_guid, 24, key: *const Guid, val: *const Guid);
delegate_mf_attr!(bs_attrs_set_string, 25, key: *const Guid, val: *const u16);
delegate_mf_attr!(bs_attrs_set_blob, 26, key: *const Guid, buf: *const u8, len: u32);
delegate_mf_attr!(bs_attrs_set_unknown, 27, key: *const Guid, unk: *mut c_void);
delegate_mf_attr!(bs_attrs_lock_store, 28);
delegate_mf_attr!(bs_attrs_unlock_store, 29);
delegate_mf_attr!(bs_attrs_get_count, 30, out: *mut u32);
delegate_mf_attr!(bs_attrs_get_item_by_index, 31, idx: u32, key: *mut Guid, val: *mut c_void);
delegate_mf_attr!(bs_attrs_copy_all_items, 32, dest: *mut c_void);

static SECURE_BYTESTREAM_ATTRS_VTBL: ImfAttributesVtbl = ImfAttributesVtbl {
    query_interface: bs_attrs_qi,
    add_ref: bs_attrs_add_ref,
    release: bs_attrs_release,
    get_item: bs_attrs_get_item,
    get_item_type: bs_attrs_get_item_type,
    compare_item: bs_attrs_compare_item,
    compare: bs_attrs_compare,
    get_uint32: bs_attrs_get_uint32,
    get_uint64: bs_attrs_get_uint64,
    get_double: bs_attrs_get_double,
    get_guid: bs_attrs_get_guid,
    get_string_length: bs_attrs_get_string_length,
    get_string: bs_attrs_get_string,
    get_allocated_string: bs_attrs_get_allocated_string,
    get_blob_size: bs_attrs_get_blob_size,
    get_blob: bs_attrs_get_blob,
    get_allocated_blob: bs_attrs_get_allocated_blob,
    get_unknown: bs_attrs_get_unknown,
    set_item: bs_attrs_set_item,
    delete_item: bs_attrs_delete_item,
    delete_all_items: bs_attrs_delete_all_items,
    set_uint32: bs_attrs_set_uint32,
    set_uint64: bs_attrs_set_uint64,
    set_double: bs_attrs_set_double,
    set_guid: bs_attrs_set_guid,
    set_string: bs_attrs_set_string,
    set_blob: bs_attrs_set_blob,
    set_unknown: bs_attrs_set_unknown,
    lock_store: bs_attrs_lock_store,
    unlock_store: bs_attrs_unlock_store,
    get_count: bs_attrs_get_count,
    get_item_by_index: bs_attrs_get_item_by_index,
    copy_all_items: bs_attrs_copy_all_items,
};

static SECURE_BYTESTREAM_VTBL: ImfByteStreamVtbl = ImfByteStreamVtbl {
    query_interface: bs_query_interface,
    add_ref: bs_add_ref,
    release: bs_release,
    get_capabilities: bs_get_capabilities,
    get_length: bs_get_length,
    set_length: bs_set_length,
    get_current_position: bs_get_current_position,
    set_current_position: bs_set_current_position,
    is_end_of_stream: bs_is_end_of_stream,
    read: bs_read,
    begin_read: bs_begin_read,
    end_read: bs_end_read,
    write: bs_write,
    begin_write: bs_begin_write,
    end_write: bs_end_write,
    seek: bs_seek,
    flush: bs_flush,
    close: bs_close,
};

/// # Safety
/// COM `IMFByteStream::QueryInterface` callback; `this` must be a live `SecureByteStreamCom`.
unsafe extern "system" fn bs_query_interface(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> HResult {
    if ppv.is_null() {
        return E_POINTER;
    }
    // SAFETY: Caller passes valid `riid` and `ppv` per COM contract.
    unsafe {
        *ppv = ptr::null_mut();
        if riid.is_null() {
            return E_POINTER;
        }
        let iid = *riid;
        if iid == IID_IUNKNOWN || iid == IID_IMFBYTESTREAM {
            *ppv = this;
            let _ = bs_add_ref(this);
            return S_OK;
        }
        if iid == IID_IMFATTRIBUTES {
            let obj = this.cast::<SecureByteStreamCom>();
            if (*obj).attrs.as_raw().is_null() {
                return E_NOINTERFACE;
            }
            // Return embedded delegating `IMFAttributes` interface pointer so `QueryInterface`
            // on it strictly preserves outer COM `IUnknown` identity (`EXT-FINAL-28`).
            *ppv = ptr::addr_of_mut!((*obj).attrs_vtbl).cast::<c_void>();
            let _ = bs_add_ref(this);
            return S_OK;
        }
    }
    E_NOINTERFACE
}

/// # Safety
/// COM `IUnknown::AddRef` callback; `this` must be a live `SecureByteStreamCom`.
unsafe extern "system" fn bs_add_ref(this: *mut c_void) -> u32 {
    // SAFETY: `this` points to a live `SecureByteStreamCom`.
    let obj = unsafe { &*this.cast::<SecureByteStreamCom>() };
    obj.refs.fetch_add(1, Ordering::Relaxed) + 1
}

/// # Safety
/// COM `IUnknown::Release` callback; `this` must be a live `SecureByteStreamCom` allocated via `Box::into_raw`.
unsafe extern "system" fn bs_release(this: *mut c_void) -> u32 {
    // SAFETY: `this` points to a live `SecureByteStreamCom` allocated via `Box::into_raw`.
    let prev = unsafe {
        (&*this.cast::<SecureByteStreamCom>())
            .refs
            .fetch_sub(1, Ordering::AcqRel)
    };
    if prev == 1 {
        // SAFETY: Last COM reference released; drop wipes underlying `SecureMediaSource`.
        unsafe {
            drop(Box::from_raw(this.cast::<SecureByteStreamCom>()));
        }
        0
    } else {
        prev.saturating_sub(1)
    }
}

/// # Safety
/// COM `IMFByteStream::GetCapabilities` callback; `caps` must be null or writable.
unsafe extern "system" fn bs_get_capabilities(_this: *mut c_void, caps: *mut u32) -> HResult {
    if caps.is_null() {
        return E_POINTER;
    }
    // SAFETY: Valid non-null out pointer.
    unsafe {
        *caps = MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_SEEKABLE;
    }
    S_OK
}

/// # Safety
/// COM `IMFByteStream::GetLength` callback; `this` must be a live `SecureByteStreamCom`.
unsafe extern "system" fn bs_get_length(this: *mut c_void, pqw_len: *mut u64) -> HResult {
    if pqw_len.is_null() {
        return E_POINTER;
    }
    // SAFETY: `this` is a valid `SecureByteStreamCom`.
    let obj = unsafe { &*this.cast::<SecureByteStreamCom>() };
    let Ok(guard) = obj.source.lock() else {
        return E_FAIL;
    };
    // SAFETY: Valid non-null out pointer.
    unsafe {
        *pqw_len = guard.length();
    }
    S_OK
}

/// # Safety
/// Read-only COM `IMFByteStream::SetLength` stub; ignores arguments and returns `E_NOTIMPL`.
const unsafe extern "system" fn bs_set_length(_this: *mut c_void, _len: u64) -> HResult {
    E_NOTIMPL
}

/// # Safety
/// COM `IMFByteStream::GetCurrentPosition` callback; `this` must be a live `SecureByteStreamCom`.
unsafe extern "system" fn bs_get_current_position(this: *mut c_void, pqw_pos: *mut u64) -> HResult {
    if pqw_pos.is_null() {
        return E_POINTER;
    }
    // SAFETY: `this` is a valid `SecureByteStreamCom`.
    let obj = unsafe { &*this.cast::<SecureByteStreamCom>() };
    let Ok(mut guard) = obj.source.lock() else {
        return E_FAIL;
    };
    // SAFETY: Valid non-null out pointer.
    unsafe {
        *pqw_pos = guard.current_position();
    }
    S_OK
}

/// # Safety
/// COM `IMFByteStream::SetCurrentPosition` callback; `this` must be a live `SecureByteStreamCom`.
unsafe extern "system" fn bs_set_current_position(this: *mut c_void, qw_pos: u64) -> HResult {
    // SAFETY: `this` is a valid `SecureByteStreamCom`.
    let obj = unsafe { &*this.cast::<SecureByteStreamCom>() };
    let Ok(mut guard) = obj.source.lock() else {
        return E_FAIL;
    };
    guard.seek_to(qw_pos).map_or_else(|hr| hr, |_| S_OK)
}

/// # Safety
/// COM `IMFByteStream::IsEndOfStream` callback; `this` must be a live `SecureByteStreamCom`.
unsafe extern "system" fn bs_is_end_of_stream(this: *mut c_void, pf_eos: *mut i32) -> HResult {
    if pf_eos.is_null() {
        return E_POINTER;
    }
    // SAFETY: `this` is a valid `SecureByteStreamCom`.
    let obj = unsafe { &*this.cast::<SecureByteStreamCom>() };
    let Ok(mut guard) = obj.source.lock() else {
        return E_FAIL;
    };
    let eos = guard.current_position() >= guard.length();
    // SAFETY: Valid non-null out pointer.
    unsafe {
        *pf_eos = i32::from(eos);
    }
    S_OK
}

/// Thread-local defense-in-depth Protected Thread DACL guard for Windows Media Foundation
/// COM callback threads executing `bs_read` / `bs_begin_read` (`CRT6-H1`).
fn ensure_mf_callback_thread_hardened() {
    thread_local! {
        static MF_THREAD_DACL_HARDENED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    MF_THREAD_DACL_HARDENED.with(|done| {
        if !done.get() && pccryptor_core::harden_current_thread_dacl() {
            done.set(true);
        }
    });
}

/// # Safety
/// COM `IMFByteStream::Read` callback; `this` is a live `SecureByteStreamCom` and `pb` has `cb` writable bytes.
unsafe extern "system" fn bs_read(
    this: *mut c_void,
    pb: *mut u8,
    cb: u32,
    pcb_read: *mut u32,
) -> HResult {
    ensure_mf_callback_thread_hardened();
    if pb.is_null() && cb > 0 {
        return E_POINTER;
    }
    // SAFETY: `this` is a valid `SecureByteStreamCom`.
    let obj = unsafe { &*this.cast::<SecureByteStreamCom>() };
    let Ok(mut guard) = obj.source.lock() else {
        return E_FAIL;
    };
    let len = usize::try_from(cb).unwrap_or(0);
    let dst = if len == 0 {
        &mut [][..]
    } else {
        // SAFETY: Caller guarantees `pb` points to at least `cb` writable bytes when `cb > 0`.
        unsafe { std::slice::from_raw_parts_mut(pb, len) }
    };
    match guard.read_bytes(dst) {
        Ok(got) => {
            if !pcb_read.is_null() {
                // SAFETY: Valid non-null out pointer.
                unsafe {
                    *pcb_read = got;
                }
            }
            S_OK
        }
        Err(hr) => {
            if !pcb_read.is_null() {
                // SAFETY: Valid non-null out pointer.
                unsafe {
                    *pcb_read = 0;
                }
            }
            hr
        }
    }
}

/// # Safety
/// COM `IMFByteStream::BeginRead` callback; `this`, `pb`, and `p_callback` follow Media Foundation COM contract.
unsafe extern "system" fn bs_begin_read(
    this: *mut c_void,
    pb: *mut u8,
    cb: u32,
    p_callback: *mut c_void,
    punk_state: *mut c_void,
) -> HResult {
    ensure_mf_callback_thread_hardened();
    if (pb.is_null() && cb > 0) || p_callback.is_null() {
        return E_POINTER;
    }
    // SAFETY: `this` is a valid `SecureByteStreamCom`.
    let obj = unsafe { &*this.cast::<SecureByteStreamCom>() };
    let read_res = {
        let Ok(mut guard) = obj.source.lock() else {
            return E_FAIL;
        };
        let len = usize::try_from(cb).unwrap_or(0);
        let dst = if len == 0 {
            &mut [][..]
        } else {
            // SAFETY: Caller guarantees `pb` remains valid until `EndRead` completes.
            unsafe { std::slice::from_raw_parts_mut(pb, len) }
        };
        guard.read_bytes(dst)
    };

    let (hr_status, bytes_read) = match read_res {
        Ok(got) => (S_OK, got),
        Err(hr) => (hr, 0),
    };
    let token = create_read_token(bytes_read);
    let mut async_raw: *mut c_void = ptr::null_mut();
    // SAFETY: Calls `MFCreateAsyncResult` with valid COM object, callback, and state.
    let hr_create = unsafe {
        (obj.create_async_result)(
            token.as_raw(),
            p_callback,
            punk_state,
            ptr::from_mut(&mut async_raw),
        )
    };
    if hr_create < 0 || async_raw.is_null() {
        return if hr_create < 0 { hr_create } else { E_FAIL };
    }
    let async_res = ComPtr(async_raw);
    // SAFETY: `IMFAsyncResult::SetStatus` is slot 5.
    unsafe {
        let set_status: unsafe extern "system" fn(*mut c_void, HResult) -> HResult =
            core::mem::transmute(async_res.vtable_slot(5));
        let _ = set_status(async_res.as_raw(), hr_status);
        let _ = (obj.invoke_callback)(async_res.as_raw());
    }
    S_OK
}

/// # Safety
/// COM `IMFByteStream::EndRead` callback; `p_result` must be a valid `IMFAsyncResult`.
unsafe extern "system" fn bs_end_read(
    _this: *mut c_void,
    p_result: *mut c_void,
    pcb_read: *mut u32,
) -> HResult {
    if p_result.is_null() || pcb_read.is_null() {
        return E_POINTER;
    }
    // SAFETY: `p_result` is a valid `IMFAsyncResult` COM interface pointer.
    unsafe {
        *pcb_read = 0;
        let vtbl = *(p_result.cast::<*const *const c_void>());
        let get_status: unsafe extern "system" fn(*mut c_void) -> HResult =
            core::mem::transmute(*vtbl.add(4));
        let st = get_status(p_result);
        if st < 0 {
            return st;
        }
        let get_object: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult =
            core::mem::transmute(*vtbl.add(6));
        let mut obj_raw: *mut c_void = ptr::null_mut();
        let hr_obj = get_object(p_result, ptr::from_mut(&mut obj_raw));
        if hr_obj < 0 || obj_raw.is_null() {
            return if hr_obj < 0 { hr_obj } else { E_FAIL };
        }
        let obj = ComPtr(obj_raw);
        let tok_vtbl = *(obj.as_raw().cast::<*const IUnknownVtbl>());
        if ptr::eq(tok_vtbl, ptr::addr_of!(READ_TOKEN_VTBL)) {
            let tok = &*obj.as_raw().cast::<ReadTokenCom>();
            *pcb_read = tok.bytes_read;
            S_OK
        } else {
            E_INVALIDARG
        }
    }
}

/// # Safety
/// Read-only COM `IMFByteStream::Write` stub; ignores arguments and returns `E_NOTIMPL`.
const unsafe extern "system" fn bs_write(
    _this: *mut c_void,
    _pb: *const u8,
    _cb: u32,
    _written: *mut u32,
) -> HResult {
    E_NOTIMPL
}

/// # Safety
/// Read-only COM `IMFByteStream::BeginWrite` stub; ignores arguments and returns `E_NOTIMPL`.
const unsafe extern "system" fn bs_begin_write(
    _this: *mut c_void,
    _pb: *const u8,
    _cb: u32,
    _cb_iface: *mut c_void,
    _state: *mut c_void,
) -> HResult {
    E_NOTIMPL
}

/// # Safety
/// Read-only COM `IMFByteStream::EndWrite` stub; ignores arguments and returns `E_NOTIMPL`.
const unsafe extern "system" fn bs_end_write(
    _this: *mut c_void,
    _res: *mut c_void,
    _written: *mut u32,
) -> HResult {
    E_NOTIMPL
}

/// # Safety
/// COM `IMFByteStream::Seek` callback; `this` must be a live `SecureByteStreamCom`.
unsafe extern "system" fn bs_seek(
    this: *mut c_void,
    origin: u32,
    offset: i64,
    _flags: u32,
    pqw_pos: *mut u64,
) -> HResult {
    // SAFETY: `this` is a valid `SecureByteStreamCom`.
    let obj = unsafe { &*this.cast::<SecureByteStreamCom>() };
    let Ok(mut guard) = obj.source.lock() else {
        return E_FAIL;
    };
    let res = match origin {
        0 => u64::try_from(offset).map_or(Err(E_INVALIDARG), |pos| guard.seek_to(pos)),
        1 => guard.seek_relative(offset),
        _ => Err(E_INVALIDARG),
    };
    match res {
        Ok(new_pos) => {
            if !pqw_pos.is_null() {
                // SAFETY: Valid non-null out pointer.
                unsafe {
                    *pqw_pos = new_pos;
                }
            }
            S_OK
        }
        Err(hr) => hr,
    }
}

/// # Safety
/// Read-only COM `IMFByteStream::Flush` no-op stub; returns `S_OK`.
const unsafe extern "system" fn bs_flush(_this: *mut c_void) -> HResult {
    S_OK
}

/// # Safety
/// COM `IMFByteStream::Close` callback; `this` must be a live `SecureByteStreamCom`.
unsafe extern "system" fn bs_close(this: *mut c_void) -> HResult {
    // SAFETY: `this` is a valid `SecureByteStreamCom`.
    let obj = unsafe { &*this.cast::<SecureByteStreamCom>() };
    if let Ok(mut guard) = obj.source.lock() {
        guard.wipe();
    }
    S_OK
}

fn mime_for_filename(name: &str) -> &'static str {
    let ext = std::path::Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("mp4" | "m4v") => "video/mp4",
        Some("mov") => "video/quicktime",
        Some("webm") => "video/webm",
        Some("mkv") => "video/x-matroska",
        Some("avi") => "video/x-msvideo",
        Some("wmv") => "video/x-ms-wmv",
        Some("mp3") => "audio/mpeg",
        Some("wav") => "audio/wav",
        Some("flac") => "audio/flac",
        Some("m4a") => "audio/mp4",
        Some("aac") => "audio/aac",
        Some("ogg") => "audio/ogg",
        Some("wma") => "audio/x-ms-wma",
        _ => "application/octet-stream",
    }
}

/// Maps `display_name` strictly onto the 14-extension allowlist in [`mime_for_filename`]
/// (`CRT6-M1`), preventing hostile extensions (e.g., `.nsc`, `.sami`, `.smi`, `.wtv`) from
/// instantiating unintended Windows Media Foundation COM byte-stream handlers.
fn synthetic_origin_name(display_name: &str) -> &'static str {
    let ext = std::path::Path::new(display_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("mp4") => "stream.mp4",
        Some("m4v") => "stream.m4v",
        Some("mov") => "stream.mov",
        Some("webm") => "stream.webm",
        Some("mkv") => "stream.mkv",
        Some("avi") => "stream.avi",
        Some("wmv") => "stream.wmv",
        Some("mp3") => "stream.mp3",
        Some("wav") => "stream.wav",
        Some("flac") => "stream.flac",
        Some("m4a") => "stream.m4a",
        Some("aac") => "stream.aac",
        Some("ogg") => "stream.ogg",
        Some("wma") => "stream.wma",
        _ => "stream.bin",
    }
}

fn create_secure_byte_stream(
    api: &MfApi,
    source: Arc<Mutex<SecureMediaSource>>,
    display_name: &str,
) -> Result<ComPtr, String> {
    let mut attrs_raw: *mut c_void = ptr::null_mut();
    // SAFETY: Creates standard `IMFAttributes` container for `MF_BYTESTREAM_ORIGIN_NAME`/`CONTENT_TYPE`.
    let hr = unsafe { (api.create_attributes)(ptr::from_mut(&mut attrs_raw), 4) };
    if hr < 0 || attrs_raw.is_null() {
        return Err(viewer_ui::mf_err_stream_attrs(hr, active_lang()));
    }
    let attrs = ComPtr(attrs_raw);
    // Pass only a strictly allowlisted synthetic origin name so Media Foundation COM never
    // retains decrypted inner filenames (`KB-06-R3-02`) or instantiates unlisted handlers (`CRT6-M1`).
    let origin = synthetic_origin_name(display_name);
    let _ = attrs_set_string(&attrs, &MF_BYTESTREAM_ORIGIN_NAME, origin);
    let _ = attrs_set_string(
        &attrs,
        &MF_BYTESTREAM_CONTENT_TYPE,
        mime_for_filename(display_name),
    );

    let boxed = Box::new(SecureByteStreamCom {
        vtbl: ptr::addr_of!(SECURE_BYTESTREAM_VTBL),
        attrs_vtbl: ptr::addr_of!(SECURE_BYTESTREAM_ATTRS_VTBL),
        refs: AtomicU32::new(1),
        source,
        attrs,
        create_async_result: api.create_async_result,
        invoke_callback: api.invoke_callback,
    });
    Ok(ComPtr(Box::into_raw(boxed).cast()))
}

fn close_byte_stream(stream: &ComPtr) {
    // SAFETY: `IMFByteStream::Close` is slot 17.
    unsafe {
        let f: unsafe extern "system" fn(*mut c_void) -> HResult =
            core::mem::transmute(stream.vtable_slot(17));
        let _ = f(stream.as_raw());
    }
}

// ---------------------------------------------------------------------------
// Dynamic `winmm.dll` waveOut audio sink (strictly in RAM, 0 disk cache)
// ---------------------------------------------------------------------------

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct WaveFormatEx {
    w_format_tag: u16,
    n_channels: u16,
    n_samples_per_sec: u32,
    n_avg_bytes_per_sec: u32,
    n_block_align: u16,
    w_bits_per_sample: u16,
    cb_size: u16,
}

#[repr(C)]
struct WaveHdr {
    lp_data: *mut u8,
    dw_buffer_length: u32,
    dw_bytes_recorded: u32,
    dw_user: usize,
    dw_flags: u32,
    dw_loops: u32,
    lp_next: *mut Self,
    reserved: usize,
}

type WaveOutOpenFn =
    unsafe extern "system" fn(*mut *mut c_void, u32, *const WaveFormatEx, usize, usize, u32) -> u32;
type WaveOutCloseFn = unsafe extern "system" fn(*mut c_void) -> u32;
type WaveOutPrepareFn = unsafe extern "system" fn(*mut c_void, *mut WaveHdr, u32) -> u32;
type WaveOutUnprepareFn = unsafe extern "system" fn(*mut c_void, *mut WaveHdr, u32) -> u32;
type WaveOutWriteFn = unsafe extern "system" fn(*mut c_void, *mut WaveHdr, u32) -> u32;
type WaveOutResetFn = unsafe extern "system" fn(*mut c_void) -> u32;

struct WinmmApi {
    module: HMODULE,
    open: WaveOutOpenFn,
    close: WaveOutCloseFn,
    prepare: WaveOutPrepareFn,
    unprepare: WaveOutUnprepareFn,
    write: WaveOutWriteFn,
    reset: WaveOutResetFn,
}

impl WinmmApi {
    fn load() -> Option<Self> {
        let module = load_dll("winmm.dll")?;
        let resolved = (
            load_sym(module, b"waveOutOpen\0"),
            load_sym(module, b"waveOutClose\0"),
            load_sym(module, b"waveOutPrepareHeader\0"),
            load_sym(module, b"waveOutUnprepareHeader\0"),
            load_sym(module, b"waveOutWrite\0"),
            load_sym(module, b"waveOutReset\0"),
        );
        let (
            Some(p_open),
            Some(p_close),
            Some(p_prep),
            Some(p_unprep),
            Some(p_write),
            Some(p_reset),
        ) = resolved
        else {
            free_module_if_set(module);
            return None;
        };
        // SAFETY: All symbols were resolved by exact Win32 ABI export names.
        unsafe {
            Some(Self {
                module,
                open: core::mem::transmute::<*const c_void, WaveOutOpenFn>(p_open),
                close: core::mem::transmute::<*const c_void, WaveOutCloseFn>(p_close),
                prepare: core::mem::transmute::<*const c_void, WaveOutPrepareFn>(p_prep),
                unprepare: core::mem::transmute::<*const c_void, WaveOutUnprepareFn>(p_unprep),
                write: core::mem::transmute::<*const c_void, WaveOutWriteFn>(p_write),
                reset: core::mem::transmute::<*const c_void, WaveOutResetFn>(p_reset),
            })
        }
    }
}

impl Drop for WinmmApi {
    fn drop(&mut self) {
        free_module_if_set(self.module);
        self.module = ptr::null_mut();
    }
}

struct WaveOutSlot {
    hdr: Box<WaveHdr>,
    pcm: Zeroizing<Vec<u8>>,
    in_flight: bool,
}

impl WaveOutSlot {
    fn new() -> Self {
        Self {
            hdr: Box::new(WaveHdr {
                lp_data: ptr::null_mut(),
                dw_buffer_length: 0,
                dw_bytes_recorded: 0,
                dw_user: 0,
                dw_flags: 0,
                dw_loops: 0,
                lp_next: ptr::null_mut(),
                reserved: 0,
            }),
            pcm: Zeroizing::new(Vec::new()),
            in_flight: false,
        }
    }
}

struct WaveOutSink {
    api: WinmmApi,
    handle: *mut c_void,
    slots: Vec<WaveOutSlot>,
}

impl WaveOutSink {
    fn open(channels: u16, sample_rate: u32, bits_per_sample: u16) -> Option<Self> {
        if channels == 0 || sample_rate == 0 || bits_per_sample != 16 {
            return None;
        }
        let api = WinmmApi::load()?;
        let block_align = channels.saturating_mul(bits_per_sample / 8);
        let avg_bytes = sample_rate.saturating_mul(u32::from(block_align));
        let fmt = WaveFormatEx {
            w_format_tag: WAVE_FORMAT_PCM,
            n_channels: channels,
            n_samples_per_sec: sample_rate,
            n_avg_bytes_per_sec: avg_bytes,
            n_block_align: block_align,
            w_bits_per_sample: bits_per_sample,
            cb_size: 0,
        };
        let mut handle: *mut c_void = ptr::null_mut();
        // SAFETY: Opens default Windows waveOut PCM sink (gracefully returns `None` if headless).
        let mmr = unsafe {
            (api.open)(
                ptr::from_mut(&mut handle),
                WAVE_MAPPER,
                ptr::from_ref(&fmt),
                0,
                0,
                0,
            )
        };
        if mmr != 0 || handle.is_null() {
            return None;
        }
        let mut slots = Vec::with_capacity(DEFAULT_AUDIO_RING_SLOTS);
        for _ in 0..DEFAULT_AUDIO_RING_SLOTS {
            slots.push(WaveOutSlot::new());
        }
        Some(Self { api, handle, slots })
    }

    fn reclaim_finished(&mut self) {
        let hdr_size = u32::try_from(core::mem::size_of::<WaveHdr>()).unwrap_or(0);
        for slot in &mut self.slots {
            // SAFETY: `dw_flags` is mutated asynchronously by the Windows `winmm` audio driver,
            // so reading it via `read_volatile` prevents stale register caching across polls.
            let flags = unsafe { ptr::read_volatile(ptr::addr_of!(slot.hdr.dw_flags)) };
            if slot.in_flight && (flags & WHDR_DONE) != 0 {
                // SAFETY: Buffer is marked `WHDR_DONE` by Windows audio driver.
                unsafe {
                    let _ =
                        (self.api.unprepare)(self.handle, ptr::from_mut(&mut *slot.hdr), hdr_size);
                }
                slot.pcm.zeroize();
                slot.pcm.clear();
                slot.in_flight = false;
            }
        }
    }

    fn has_free_slot(&mut self) -> bool {
        self.reclaim_finished();
        self.slots.iter().any(|s| !s.in_flight)
    }

    fn submit_pcm(&mut self, mut pcm: Zeroizing<Vec<u8>>) -> bool {
        self.reclaim_finished();
        if pcm.is_empty() {
            return true;
        }
        let Some(slot) = self.slots.iter_mut().find(|s| !s.in_flight) else {
            pcm.zeroize();
            return false;
        };
        let Ok(byte_len) = u32::try_from(pcm.len()) else {
            pcm.zeroize();
            return false;
        };
        slot.pcm = pcm;
        slot.hdr.lp_data = slot.pcm.as_mut_ptr();
        slot.hdr.dw_buffer_length = byte_len;
        slot.hdr.dw_flags = 0;
        slot.hdr.dw_loops = 0;
        let hdr_size = u32::try_from(core::mem::size_of::<WaveHdr>()).unwrap_or(0);
        // SAFETY: `slot.hdr` and `slot.pcm` remain pinned at fixed addresses until `unprepare`.
        unsafe {
            if (self.api.prepare)(self.handle, ptr::from_mut(&mut *slot.hdr), hdr_size) != 0 {
                slot.pcm.zeroize();
                slot.pcm.clear();
                return false;
            }
            if (self.api.write)(self.handle, ptr::from_mut(&mut *slot.hdr), hdr_size) != 0 {
                let _ = (self.api.unprepare)(self.handle, ptr::from_mut(&mut *slot.hdr), hdr_size);
                slot.pcm.zeroize();
                slot.pcm.clear();
                return false;
            }
        }
        slot.in_flight = true;
        true
    }

    fn reset_and_zeroize(&mut self) {
        if self.handle.is_null() {
            return;
        }
        let hdr_size = u32::try_from(core::mem::size_of::<WaveHdr>()).unwrap_or(0);
        // SAFETY: `waveOutReset` immediately returns all pending buffers as `WHDR_DONE`.
        unsafe {
            let _ = (self.api.reset)(self.handle);
        }
        for slot in &mut self.slots {
            if slot.in_flight {
                // SAFETY: All pending buffers were stopped by `waveOutReset`.
                unsafe {
                    let _ =
                        (self.api.unprepare)(self.handle, ptr::from_mut(&mut *slot.hdr), hdr_size);
                }
                slot.in_flight = false;
            }
            slot.pcm.zeroize();
            slot.pcm.clear();
        }
    }
}

impl Drop for WaveOutSink {
    fn drop(&mut self) {
        self.reset_and_zeroize();
        if !self.handle.is_null() {
            // SAFETY: Closes owned `HWAVEOUT` handle after all headers are unprepared.
            unsafe {
                let _ = (self.api.close)(self.handle);
            }
            self.handle = ptr::null_mut();
        }
    }
}

fn process_pcm16_volume_and_speed(
    raw_pcm: &[u8],
    channels: u16,
    volume_pct: u8,
    muted: bool,
    speed_pct: u32,
) -> Zeroizing<Vec<u8>> {
    let ch = usize::from(channels.max(1));
    let frame_bytes = ch.saturating_mul(2);
    if frame_bytes == 0 || raw_pcm.len() < frame_bytes {
        return Zeroizing::new(Vec::new());
    }
    let in_frames = raw_pcm.len() / frame_bytes;
    let eff_vol = if muted {
        0i32
    } else {
        i32::from(volume_pct.min(100))
    };
    let spd = speed_pct.clamp(50, 200);

    // Fixed-point 16.16 resampling so speed 0.5x..2.0x stays in sync with video clock.
    let step_q16 = ((u64::from(spd) << 16) / 100).max(1);
    let out_frames = usize::try_from((in_frames as u64).saturating_mul(100) / u64::from(spd))
        .unwrap_or(in_frames)
        .max(1);

    let mut out = Zeroizing::new(Vec::with_capacity(out_frames.saturating_mul(frame_bytes)));
    let mut pos_q16 = 0u64;
    for _ in 0..out_frames {
        let src_frame = usize::try_from(pos_q16 >> 16)
            .unwrap_or(0)
            .min(in_frames.saturating_sub(1));
        let base = src_frame.saturating_mul(frame_bytes);
        for c in 0..ch {
            let off = base + c * 2;
            let sample = match (raw_pcm.get(off), raw_pcm.get(off + 1)) {
                (Some(&lo), Some(&hi)) => i16::from_le_bytes([lo, hi]),
                _ => 0,
            };
            let scaled = (i32::from(sample) * eff_vol) / 100;
            let clamped =
                i16::try_from(scaled.clamp(i32::from(i16::MIN), i32::from(i16::MAX))).unwrap_or(0);
            out.extend_from_slice(&clamped.to_le_bytes());
        }
        pos_q16 = pos_q16.saturating_add(step_q16);
    }
    out
}

// ---------------------------------------------------------------------------
// Shared video frame slot & playback session
// ---------------------------------------------------------------------------

struct VideoFrameSlot {
    width: u32,
    height: u32,
    bgra: Zeroizing<Vec<u8>>,
    seq: u64,
}

impl VideoFrameSlot {
    fn new() -> Self {
        Self {
            width: 0,
            height: 0,
            bgra: Zeroizing::new(Vec::new()),
            seq: 0,
        }
    }

    fn store_rgb32(&mut self, width: u32, height: u32, stride: i32, raw: &[u8]) {
        let row_bytes = usize::try_from(width).unwrap_or(0).saturating_mul(4);
        let h_usize = usize::try_from(height).unwrap_or(0);
        let total = row_bytes.saturating_mul(h_usize);
        if total == 0 || total > MAX_VIDEO_FRAME_BYTES {
            return;
        }
        let abs_stride = usize::try_from(stride.unsigned_abs())
            .unwrap_or(row_bytes)
            .max(row_bytes);
        if self.bgra.len() != total {
            self.bgra.zeroize();
            self.bgra = Zeroizing::new(vec![0u8; total]);
        }
        let bottom_up = stride < 0;
        for y in 0..h_usize {
            let src_row = if bottom_up {
                h_usize.saturating_sub(1).saturating_sub(y)
            } else {
                y
            };
            let src_off = src_row.saturating_mul(abs_stride);
            let dst_off = y.saturating_mul(row_bytes);
            if let (Some(src), Some(dst)) = (
                raw.get(src_off..src_off + row_bytes),
                self.bgra.get_mut(dst_off..dst_off + row_bytes),
            ) {
                dst.copy_from_slice(src);
                for [_, _, _, alpha] in dst.as_chunks_mut::<4>().0 {
                    *alpha = 255;
                }
            }
        }
        self.width = width;
        self.height = height;
        self.seq = self.seq.wrapping_add(1);
    }

    fn wipe(&mut self) {
        self.bgra.zeroize();
        self.bgra.clear();
        self.width = 0;
        self.height = 0;
    }
}

impl Drop for VideoFrameSlot {
    fn drop(&mut self) {
        self.wipe();
    }
}

struct SharedMediaAtomics {
    playing: AtomicBool,
    position_ms: AtomicU64,
    duration_ms: AtomicU64,
    seek_gen: AtomicU64,
    volume_pct: AtomicU8,
    muted: AtomicBool,
    speed_pct: AtomicU32,
    video_frames_decoded: AtomicU64,
    audio_samples_decoded: AtomicU64,
    frame_dirty: AtomicBool,
}

impl SharedMediaAtomics {
    const fn new(duration_ms: u64) -> Self {
        Self {
            playing: AtomicBool::new(false),
            position_ms: AtomicU64::new(0),
            duration_ms: AtomicU64::new(duration_ms),
            seek_gen: AtomicU64::new(0),
            volume_pct: AtomicU8::new(85),
            muted: AtomicBool::new(false),
            speed_pct: AtomicU32::new(PlaybackSpeed::X1_00.percent()),
            video_frames_decoded: AtomicU64::new(0),
            audio_samples_decoded: AtomicU64::new(0),
            frame_dirty: AtomicBool::new(false),
        }
    }
}

#[derive(Clone, Copy)]
enum MediaCmd {
    Play,
    Pause,
    PauseAndWipe,
    SeekMs(u64, u64),
    MuteChanged,
    SpeedChanged,
    Shutdown,
}

struct WorkerOpenConfig {
    source: Arc<Mutex<SecureMediaSource>>,
    source_kind: MediaSourceKind,
    virtual_locked: bool,
    display_name: Zeroizing<String>,
    content_kind: ContentKind,
    frame_slot: Arc<Mutex<VideoFrameSlot>>,
    atomics: Arc<SharedMediaAtomics>,
}

struct ConfiguredStreams {
    video_idx: Option<u32>,
    audio_idx: Option<u32>,
    video_dims: (u32, u32),
    video_stride: i32,
    audio_rate: u32,
    audio_channels: u16,
    audio_bits: u16,
}

fn configure_source_reader(api: &MfApi, sr: &ComPtr) -> Result<ConfiguredStreams, String> {
    let mut video_idx = None;
    let mut audio_idx = None;
    for idx in 0u32..16 {
        let Some(mt) = sr_get_native_media_type(sr, idx, 0) else {
            break;
        };
        if let Some(major) = attrs_get_guid(&mt, &MF_MT_MAJOR_TYPE) {
            if major == MF_MEDIA_TYPE_VIDEO && video_idx.is_none() {
                video_idx = Some(idx);
            } else if major == MF_MEDIA_TYPE_AUDIO && audio_idx.is_none() {
                audio_idx = Some(idx);
            }
        }
    }

    let _ = sr_set_stream_selection(sr, MF_SOURCE_READER_ALL_STREAMS, false);

    let mut cfg = ConfiguredStreams {
        video_idx: None,
        audio_idx: None,
        video_dims: (0, 0),
        video_stride: 0,
        audio_rate: 0,
        audio_channels: 0,
        audio_bits: 0,
    };

    if let Some(vidx) = video_idx {
        if configure_video_output(api, sr, vidx, &mut cfg) {
            cfg.video_idx = Some(vidx);
            let _ = sr_set_stream_selection(sr, vidx, true);
        }
    }
    if let Some(aidx) = audio_idx {
        if configure_audio_output(api, sr, aidx, &mut cfg) {
            cfg.audio_idx = Some(aidx);
            let _ = sr_set_stream_selection(sr, aidx, true);
        }
    }

    if cfg.video_idx.is_none() && cfg.audio_idx.is_none() {
        return Err(String::from(viewer_ui::mf_err_unsupported_codec(
            active_lang(),
        )));
    }
    Ok(cfg)
}

fn configure_video_output(
    api: &MfApi,
    sr: &ComPtr,
    vidx: u32,
    cfg: &mut ConfiguredStreams,
) -> bool {
    let mut mt_raw: *mut c_void = ptr::null_mut();
    // SAFETY: Creates `IMFMediaType` requesting uncompressed `MFVideoFormat_RGB32`.
    let hr = unsafe { (api.create_media_type)(ptr::from_mut(&mut mt_raw)) };
    if hr < 0 || mt_raw.is_null() {
        return false;
    }
    let mt = ComPtr(mt_raw);
    let _ = attrs_set_guid(&mt, &MF_MT_MAJOR_TYPE, &MF_MEDIA_TYPE_VIDEO);
    let _ = attrs_set_guid(&mt, &MF_MT_SUBTYPE, &MF_VIDEO_FORMAT_RGB32);
    if sr_set_current_media_type(sr, vidx, &mt) < 0 {
        return false;
    }
    read_video_geometry(sr, vidx, &mut cfg.video_dims, &mut cfg.video_stride)
}

fn read_video_geometry(sr: &ComPtr, vidx: u32, dims: &mut (u32, u32), stride: &mut i32) -> bool {
    let Some(cur_mt) = sr_get_current_media_type(sr, vidx) else {
        return false;
    };
    let Some(packed) = attrs_get_uint64(&cur_mt, &MF_MT_FRAME_SIZE) else {
        return false;
    };
    let w = u32::try_from(packed >> 32).unwrap_or(0);
    let h = u32::try_from(packed & 0xFFFF_FFFF).unwrap_or(0);
    if w == 0 || h == 0 || w > MAX_VIDEO_DIM || h > MAX_VIDEO_DIM {
        return false;
    }
    *dims = (w, h);
    let default_stride = i32::try_from(w.saturating_mul(4)).unwrap_or(0);
    *stride =
        attrs_get_uint32(&cur_mt, &MF_MT_DEFAULT_STRIDE).map_or(default_stride, u32::cast_signed);
    true
}

fn configure_audio_output(
    api: &MfApi,
    sr: &ComPtr,
    aidx: u32,
    cfg: &mut ConfiguredStreams,
) -> bool {
    let mut mt_raw: *mut c_void = ptr::null_mut();
    // SAFETY: Creates `IMFMediaType` requesting uncompressed 16-bit PCM audio.
    let hr = unsafe { (api.create_media_type)(ptr::from_mut(&mut mt_raw)) };
    if hr < 0 || mt_raw.is_null() {
        return false;
    }
    let mt = ComPtr(mt_raw);
    let _ = attrs_set_guid(&mt, &MF_MT_MAJOR_TYPE, &MF_MEDIA_TYPE_AUDIO);
    let _ = attrs_set_guid(&mt, &MF_MT_SUBTYPE, &MF_AUDIO_FORMAT_PCM);
    let _ = attrs_set_uint32(&mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    if sr_set_current_media_type(sr, aidx, &mt) < 0 {
        return false;
    }
    let Some(cur_mt) = sr_get_current_media_type(sr, aidx) else {
        return false;
    };
    cfg.audio_rate = attrs_get_uint32(&cur_mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND).unwrap_or(44_100);
    cfg.audio_channels =
        u16::try_from(attrs_get_uint32(&cur_mt, &MF_MT_AUDIO_NUM_CHANNELS).unwrap_or(2))
            .unwrap_or(2);
    cfg.audio_bits =
        u16::try_from(attrs_get_uint32(&cur_mt, &MF_MT_AUDIO_BITS_PER_SAMPLE).unwrap_or(16))
            .unwrap_or(16);
    cfg.audio_rate > 0 && cfg.audio_channels > 0
}

fn format_codec_open_error(display_name: &str, hr: HResult) -> String {
    let ext = std::path::Path::new(display_name)
        .extension()
        .and_then(|e| e.to_str())
        .filter(|e| !e.is_empty() && e.len() <= 10 && e.bytes().all(|b| b.is_ascii_alphanumeric()))
        .map_or_else(|| String::from("MEDIA"), str::to_ascii_uppercase);
    viewer_ui::mf_err_open_codec(&ext, hr, active_lang())
}

struct PlaybackClock {
    anchor_wall: Instant,
    anchor_media_ms: u64,
}

impl PlaybackClock {
    fn reset(&mut self, media_ms: u64) {
        self.anchor_wall = Instant::now();
        self.anchor_media_ms = media_ms;
    }

    fn wait_until_sample(
        &self,
        sample_ms: u64,
        speed_pct: u32,
        rx: &Receiver<MediaCmd>,
    ) -> Option<MediaCmd> {
        if sample_ms <= self.anchor_media_ms {
            return None;
        }
        let media_delta = sample_ms - self.anchor_media_ms;
        let target_wall_ms = media_delta.saturating_mul(100) / u64::from(speed_pct.max(50));
        let target_wall = self.anchor_wall + Duration::from_millis(target_wall_ms);
        loop {
            let now = Instant::now();
            if now >= target_wall {
                return None;
            }
            let wait = (target_wall - now).min(Duration::from_millis(12));
            if let Ok(cmd) = rx.recv_timeout(wait) {
                return Some(cmd);
            }
        }
    }
}

struct MediaWorker {
    sr: ComPtr,
    cfg: ConfiguredStreams,
    audio_sink: Option<WaveOutSink>,
    frame_slot: Arc<Mutex<VideoFrameSlot>>,
    atomics: Arc<SharedMediaAtomics>,
    clock: PlaybackClock,
    video_eof: bool,
    audio_eof: bool,
    at_end: bool,
}

impl MediaWorker {
    fn decode_one_video_preview(&mut self) {
        let Some(vidx) = self.cfg.video_idx else {
            return;
        };
        for _ in 0..8 {
            let Ok(out) = sr_read_sample(&self.sr, vidx) else {
                break;
            };
            if (out.flags & MF_SOURCE_READERF_CURRENTMEDIATYPECHANGED) != 0 {
                let _ = read_video_geometry(
                    &self.sr,
                    vidx,
                    &mut self.cfg.video_dims,
                    &mut self.cfg.video_stride,
                );
            }
            if let Some(mut sample) = out.sample {
                if let Ok(raw) = sample_copy_to_zeroizing(&mut sample, MAX_VIDEO_FRAME_BYTES) {
                    if let Ok(mut slot) = self.frame_slot.lock() {
                        slot.store_rgb32(
                            self.cfg.video_dims.0,
                            self.cfg.video_dims.1,
                            self.cfg.video_stride,
                            &raw,
                        );
                    }
                    self.atomics
                        .video_frames_decoded
                        .fetch_add(1, Ordering::Relaxed);
                    self.atomics.frame_dirty.store(true, Ordering::Release);
                    break;
                }
            }
            if (out.flags & MF_SOURCE_READERF_ENDOFSTREAM) != 0 {
                break;
            }
        }
        let _ = sr_flush(&self.sr, MF_SOURCE_READER_ALL_STREAMS);
        let _ = sr_set_current_position(&self.sr, 0);
    }

    fn perform_seek(&mut self, target_ms: u64, seek_gen: u64) {
        if seek_gen != self.atomics.seek_gen.load(Ordering::Acquire) {
            return;
        }
        let dur = self.atomics.duration_ms.load(Ordering::Relaxed);
        let clamped = if dur > 0 {
            target_ms.min(dur)
        } else {
            target_ms
        };
        if let Some(ref mut sink) = self.audio_sink {
            sink.reset_and_zeroize();
        }
        let _ = sr_flush(&self.sr, MF_SOURCE_READER_ALL_STREAMS);
        let target_100ns = i64::try_from(clamped.saturating_mul(10_000)).unwrap_or(0);
        let _ = sr_set_current_position(&self.sr, target_100ns);
        self.video_eof = self.cfg.video_idx.is_none();
        self.audio_eof = self.cfg.audio_idx.is_none();
        self.at_end = false;
        if seek_gen != self.atomics.seek_gen.load(Ordering::Acquire) {
            return;
        }
        self.atomics.position_ms.store(clamped, Ordering::Release);
        self.clock.reset(clamped);

        if let Some(vidx) = self.cfg.video_idx {
            if let Ok(out) = sr_read_sample(&self.sr, vidx) {
                if seek_gen != self.atomics.seek_gen.load(Ordering::Acquire) {
                    return;
                }
                // CRT6-L10: Refresh video dimensions/stride on dynamic resolution/format change.
                if (out.flags & MF_SOURCE_READERF_CURRENTMEDIATYPECHANGED) != 0 {
                    let _ = read_video_geometry(
                        &self.sr,
                        vidx,
                        &mut self.cfg.video_dims,
                        &mut self.cfg.video_stride,
                    );
                }
                if let Some(mut sample) = out.sample {
                    if let Ok(raw) = sample_copy_to_zeroizing(&mut sample, MAX_VIDEO_FRAME_BYTES) {
                        if let Ok(mut slot) = self.frame_slot.lock() {
                            slot.store_rgb32(
                                self.cfg.video_dims.0,
                                self.cfg.video_dims.1,
                                self.cfg.video_stride,
                                &raw,
                            );
                        }
                        self.atomics
                            .video_frames_decoded
                            .fetch_add(1, Ordering::Relaxed);
                        self.atomics.frame_dirty.store(true, Ordering::Release);
                    }
                }
            }
        }
    }

    fn handle_cmd(&mut self, cmd: MediaCmd) -> bool {
        match cmd {
            MediaCmd::Play => {
                if self.at_end {
                    let cur_gen = self.atomics.seek_gen.load(Ordering::Acquire);
                    self.perform_seek(0, cur_gen);
                }
                let pos = self.atomics.position_ms.load(Ordering::Acquire);
                self.clock.reset(pos);
                self.atomics.playing.store(true, Ordering::Release);
            }
            MediaCmd::Pause => {
                self.atomics.playing.store(false, Ordering::Release);
                if let Some(ref mut sink) = self.audio_sink {
                    sink.reset_and_zeroize();
                }
            }
            MediaCmd::PauseAndWipe => {
                self.atomics.playing.store(false, Ordering::Release);
                if let Some(ref mut sink) = self.audio_sink {
                    sink.reset_and_zeroize();
                }
                if let Ok(mut slot) = self.frame_slot.lock() {
                    slot.wipe();
                }
            }
            MediaCmd::SeekMs(ms, seek_gen) => self.perform_seek(ms, seek_gen),
            MediaCmd::MuteChanged => {
                if self.atomics.muted.load(Ordering::Acquire) {
                    if let Some(ref mut sink) = self.audio_sink {
                        sink.reset_and_zeroize();
                    }
                }
            }
            MediaCmd::SpeedChanged => {
                let pos = self.atomics.position_ms.load(Ordering::Acquire);
                self.clock.reset(pos);
                if let Some(ref mut sink) = self.audio_sink {
                    sink.reset_and_zeroize();
                }
            }
            MediaCmd::Shutdown => return false,
        }
        true
    }

    fn step_playing(&mut self, rx: &Receiver<MediaCmd>) -> Option<MediaCmd> {
        let start_gen = self.atomics.seek_gen.load(Ordering::Acquire);
        let Ok(out) = sr_read_sample(&self.sr, MF_SOURCE_READER_ANY_STREAM) else {
            self.atomics.playing.store(false, Ordering::Release);
            return None;
        };
        let is_video = Some(out.actual_stream) == self.cfg.video_idx;
        let is_audio = Some(out.actual_stream) == self.cfg.audio_idx;

        if (out.flags & MF_SOURCE_READERF_CURRENTMEDIATYPECHANGED) != 0 && is_video {
            let _ = read_video_geometry(
                &self.sr,
                out.actual_stream,
                &mut self.cfg.video_dims,
                &mut self.cfg.video_stride,
            );
        }

        if (out.flags & MF_SOURCE_READERF_ENDOFSTREAM) != 0 {
            if is_video {
                self.video_eof = true;
            }
            if is_audio {
                self.audio_eof = true;
            }
            if self.video_eof && self.audio_eof {
                let dur = self.atomics.duration_ms.load(Ordering::Relaxed);
                if dur > 0 && start_gen == self.atomics.seek_gen.load(Ordering::Acquire) {
                    self.atomics.position_ms.store(dur, Ordering::Release);
                }
                self.at_end = true;
                self.atomics.playing.store(false, Ordering::Release);
            }
            return None;
        }

        let sample_ms = u64::try_from(out.timestamp_100ns.max(0)).unwrap_or(0) / 10_000;
        let speed_pct = self.atomics.speed_pct.load(Ordering::Relaxed);

        if let Some(mut sample) = out.sample {
            if is_video {
                if let Some(early_cmd) = self.clock.wait_until_sample(sample_ms, speed_pct, rx) {
                    return Some(early_cmd);
                }
                if start_gen != self.atomics.seek_gen.load(Ordering::Acquire) {
                    return None;
                }
                if let Ok(raw) = sample_copy_to_zeroizing(&mut sample, MAX_VIDEO_FRAME_BYTES) {
                    if let Ok(mut slot) = self.frame_slot.lock() {
                        slot.store_rgb32(
                            self.cfg.video_dims.0,
                            self.cfg.video_dims.1,
                            self.cfg.video_stride,
                            &raw,
                        );
                    }
                    self.atomics
                        .video_frames_decoded
                        .fetch_add(1, Ordering::Relaxed);
                    if start_gen == self.atomics.seek_gen.load(Ordering::Acquire) {
                        self.atomics.position_ms.store(sample_ms, Ordering::Release);
                    }
                    self.atomics.frame_dirty.store(true, Ordering::Release);
                }
            } else if is_audio {
                if start_gen != self.atomics.seek_gen.load(Ordering::Acquire) {
                    return None;
                }
                if let Ok(raw) = sample_copy_to_zeroizing(&mut sample, 8 * 1024 * 1024) {
                    let vol = self.atomics.volume_pct.load(Ordering::Relaxed);
                    let muted = self.atomics.muted.load(Ordering::Relaxed);
                    let processed = process_pcm16_volume_and_speed(
                        &raw,
                        self.cfg.audio_channels,
                        vol,
                        muted,
                        speed_pct,
                    );
                    self.atomics
                        .audio_samples_decoded
                        .fetch_add(1, Ordering::Relaxed);
                    if start_gen == self.atomics.seek_gen.load(Ordering::Acquire) {
                        self.atomics.position_ms.store(sample_ms, Ordering::Release);
                    }

                    if let Some(ref mut sink) = self.audio_sink {
                        while !sink.has_free_slot() {
                            if let Ok(cmd) = rx.recv_timeout(Duration::from_millis(8)) {
                                return Some(cmd);
                            }
                        }
                        let _ = sink.submit_pcm(processed);
                    } else if let Some(early_cmd) =
                        self.clock.wait_until_sample(sample_ms, speed_pct, rx)
                    {
                        return Some(early_cmd);
                    }
                }
            }
        }
        None
    }
}

fn open_mf_worker_resources(
    api: &MfApi,
    mut open_cfg: WorkerOpenConfig,
) -> Result<(ComPtr, MediaWorker, MediaStreamInfo), String> {
    let source_kind = open_cfg.source_kind;
    let vlocked = open_cfg.virtual_locked;

    let byte_stream = create_secure_byte_stream(api, open_cfg.source, &open_cfg.display_name)?;

    let mut sr_attrs_raw: *mut c_void = ptr::null_mut();
    // SAFETY: Allocates `IMFAttributes` enabling YUV->RGB32 video processing.
    let hr_a = unsafe { (api.create_attributes)(ptr::from_mut(&mut sr_attrs_raw), 2) };
    if hr_a < 0 || sr_attrs_raw.is_null() {
        close_byte_stream(&byte_stream);
        return Err(format_codec_open_error(&open_cfg.display_name, hr_a));
    }
    let sr_attrs = ComPtr(sr_attrs_raw);
    let _ = attrs_set_uint32(&sr_attrs, &MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING, 1);

    let mut sr_raw: *mut c_void = ptr::null_mut();
    // SAFETY: Creates `IMFSourceReader` strictly from our in-memory `SecureByteStreamCom`.
    let hr_sr = unsafe {
        (api.create_source_reader)(
            byte_stream.as_raw(),
            sr_attrs.as_raw(),
            ptr::from_mut(&mut sr_raw),
        )
    };
    // KB-14I-01: Harden any `LdrpThreadPool` (`SKIP_THREAD_ATTACH`) workers spawned during MF codec load.
    let _ = pccryptor_core::sweep_process_threads_dacl();
    if hr_sr < 0 || sr_raw.is_null() {
        close_byte_stream(&byte_stream);
        return Err(format_codec_open_error(&open_cfg.display_name, hr_sr));
    }
    let sr = ComPtr(sr_raw);

    let cfg = match configure_source_reader(api, &sr) {
        Ok(c) => c,
        Err(msg) => {
            drop(sr);
            close_byte_stream(&byte_stream);
            return Err(msg);
        }
    };

    let duration_ms = sr_get_duration_ms(api, &sr);
    open_cfg
        .atomics
        .duration_ms
        .store(duration_ms, Ordering::Relaxed);

    let audio_sink = if cfg.audio_idx.is_some() {
        WaveOutSink::open(cfg.audio_channels, cfg.audio_rate, cfg.audio_bits)
    } else {
        None
    };

    let info = MediaStreamInfo {
        display_name: core::mem::take(&mut *open_cfg.display_name),
        content_kind: open_cfg.content_kind,
        caps: MediaStreamCaps {
            has_video: cfg.video_idx.is_some(),
            has_audio: cfg.audio_idx.is_some(),
            virtual_locked: vlocked,
        },
        source_kind,
        video_dims: cfg.video_dims,
        audio_sample_rate: cfg.audio_rate,
        audio_channels: cfg.audio_channels,
        duration_ms,
    };

    let video_eof = cfg.video_idx.is_none();
    let audio_eof = cfg.audio_idx.is_none();
    let mut worker = MediaWorker {
        sr,
        cfg,
        audio_sink,
        frame_slot: open_cfg.frame_slot,
        atomics: open_cfg.atomics,
        clock: PlaybackClock {
            anchor_wall: Instant::now(),
            anchor_media_ms: 0,
        },
        video_eof,
        audio_eof,
        at_end: false,
    };
    worker.decode_one_video_preview();
    // KB-14I-01: Catch any late codec/audio DLL-loader threadpool workers before signaling ready.
    let _ = pccryptor_core::sweep_process_threads_dacl();

    Ok((byte_stream, worker, info))
}

fn media_worker_main(
    open_cfg: WorkerOpenConfig,
    cmd_rx: &Receiver<MediaCmd>,
    init_tx: &Sender<Result<MediaStreamInfo, String>>,
) {
    // SAFETY: Initializes MTA COM on the dedicated media worker thread.
    let hr_com = unsafe {
        CoInitializeEx(
            ptr::null(),
            u32::try_from(COINIT_MULTITHREADED).unwrap_or(0),
        )
    };
    let com_ok = hr_com >= 0;

    let api = match MfApi::load() {
        Ok(a) => a,
        Err(msg) => {
            let _ = init_tx.send(Err(msg));
            if com_ok {
                // SAFETY: Balances `CoInitializeEx`.
                unsafe {
                    CoUninitialize();
                }
            }
            return;
        }
    };

    // SAFETY: `MFSTARTUP_LITE` (`MFSTARTUP_NOSOCKET`) starts Media Foundation with zero Winsock init.
    let hr_mf = unsafe { (api.startup)(MF_VERSION, MFSTARTUP_LITE) };
    // KB-14I-01: Harden any `LdrpThreadPool` (`SKIP_THREAD_ATTACH`) workers spawned by `MFStartup`.
    let _ = pccryptor_core::sweep_process_threads_dacl();
    if hr_mf < 0 {
        let _ = init_tx.send(Err(viewer_ui::mf_err_startup(hr_mf, active_lang())));
        if com_ok {
            // SAFETY: Balances `CoInitializeEx`.
            unsafe {
                CoUninitialize();
            }
        }
        return;
    }

    let (byte_stream, mut worker, info) = match open_mf_worker_resources(&api, open_cfg) {
        Ok(triple) => triple,
        Err(msg) => {
            let _ = init_tx.send(Err(msg));
            // SAFETY: Balances `MFStartup` + `CoInitializeEx`.
            unsafe {
                let _ = (api.shutdown)();
                if com_ok {
                    CoUninitialize();
                }
            }
            return;
        }
    };

    let _ = init_tx.send(Ok(info));

    let mut pending_cmd: Option<MediaCmd> = None;
    loop {
        let _ = pccryptor_core::sweep_process_threads_dacl_if_dll_loaded();
        if let Some(cmd) = pending_cmd.take() {
            if !worker.handle_cmd(cmd) {
                break;
            }
            continue;
        }
        if worker.atomics.playing.load(Ordering::Acquire) {
            if let Ok(cmd) = cmd_rx.try_recv() {
                if !worker.handle_cmd(cmd) {
                    break;
                }
                continue;
            }
            pending_cmd = worker.step_playing(cmd_rx);
        } else {
            match cmd_rx.recv() {
                Ok(cmd) => {
                    if !worker.handle_cmd(cmd) {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }

    // Deterministic teardown: silence & zeroize audio, wipe video frame, close/wipe byte stream.
    if let Some(ref mut sink) = worker.audio_sink {
        sink.reset_and_zeroize();
    }
    if let Ok(mut slot) = worker.frame_slot.lock() {
        slot.wipe();
    }
    drop(worker);
    close_byte_stream(&byte_stream);
    drop(byte_stream);

    // SAFETY: Balances `MFStartup` and `CoInitializeEx` cleanly after all MF objects are dropped.
    unsafe {
        let _ = (api.shutdown)();
        if com_ok {
            CoUninitialize();
        }
    }
    let _ = pccryptor_core::sweep_process_threads_dacl_if_dll_loaded();
}

/// Bounded join timeout in [`MediaPlayerSession::wipe_and_close`] so a wedged OS Media Foundation
/// codec can NEVER hang Panic Close (`Esc`) or `WTS_SESSION_LOCK` (`CRT7-M4`).
const WIPE_CLOSE_JOIN_TIMEOUT: Duration = Duration::from_millis(1200);

/// Live streaming Windows Media Foundation session backed by a custom COM `IMFByteStream` over
/// zero-trace RAM (`SecureRandomAccessReader` or `LockedBytes`, `0` disk cache, `0` external players).
pub struct MediaPlayerSession {
    info: MediaStreamInfo,
    frame_slot: Arc<Mutex<VideoFrameSlot>>,
    atomics: Arc<SharedMediaAtomics>,
    aborted: Arc<AtomicBool>,
    source: Arc<Mutex<SecureMediaSource>>,
    cmd_tx: Option<Sender<MediaCmd>>,
    worker: Option<JoinHandle<()>>,
}

impl MediaPlayerSession {
    /// Opens an encrypted streaming media source (`SecureRandomAccessReader` or `LockedBytes`)
    /// through custom COM `IMFByteStream` + Windows Media Foundation `IMFSourceReader`.
    ///
    /// # Errors
    /// Returns a clear Russian diagnostic error if Media Foundation is unavailable or lacks a
    /// codec for the container/stream (never writes `.tmp` and never launches external players).
    pub fn open(
        input: SecureMediaInput,
        display_name: Zeroizing<String>,
        content_kind: ContentKind,
    ) -> Result<Self, String> {
        let source_kind = match &input {
            SecureMediaInput::RandomAccess(_) => MediaSourceKind::RandomAccess,
            SecureMediaInput::SubRange(sr) => {
                if sr.is_streaming_random_access() {
                    MediaSourceKind::RandomAccess
                } else {
                    MediaSourceKind::LockedMemory
                }
            }
            SecureMediaInput::LockedMemory(_) => MediaSourceKind::LockedMemory,
        };
        let virtual_locked = match &input {
            SecureMediaInput::RandomAccess(r) => r.is_window_locked(),
            SecureMediaInput::SubRange(sr) => sr.is_virtual_locked(),
            SecureMediaInput::LockedMemory(b) => b.is_locked(),
        };
        let frame_slot = Arc::new(Mutex::new(VideoFrameSlot::new()));
        let atomics = Arc::new(SharedMediaAtomics::new(0));
        let aborted = Arc::new(AtomicBool::new(false));
        let source = Arc::new(Mutex::new(SecureMediaSource::from_input(
            input,
            Arc::clone(&aborted),
        )));
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let (init_tx, init_rx) = mpsc::channel();

        let open_cfg = WorkerOpenConfig {
            source: Arc::clone(&source),
            source_kind,
            virtual_locked,
            display_name,
            content_kind,
            frame_slot: Arc::clone(&frame_slot),
            atomics: Arc::clone(&atomics),
        };

        let worker = thread::Builder::new()
            .name(String::from("pccryptor-mf"))
            .spawn(move || {
                let _ = pccryptor_core::harden_current_thread_dacl();
                media_worker_main(open_cfg, &cmd_rx, &init_tx);
            })
            .map_err(|_| {
                aborted.store(true, Ordering::Release);
                if let Ok(mut src) = source.try_lock() {
                    src.wipe();
                }
                String::from(viewer_ui::mf_err_spawn_thread(active_lang()))
            })?;

        match init_rx.recv_timeout(Duration::from_secs(15)) {
            Ok(Ok(info)) => Ok(Self {
                info,
                frame_slot,
                atomics,
                aborted,
                source,
                cmd_tx: Some(cmd_tx),
                worker: Some(worker),
            }),
            Ok(Err(msg)) => {
                aborted.store(true, Ordering::Release);
                if let Ok(mut src) = source.try_lock() {
                    src.wipe();
                }
                let _ = worker.join();
                if let Ok(mut src) = source.try_lock() {
                    src.wipe();
                }
                Err(msg)
            }
            Err(_) => {
                // CRT6-M3 / CRT7-M4: Signal immediate abort AND wipe the shared `SecureMediaSource`
                // directly right away even if a wedged codec never calls `bs_read`/`bs_seek` again.
                aborted.store(true, Ordering::Release);
                atomics.playing.store(false, Ordering::Release);
                if let Ok(mut slot) = frame_slot.lock() {
                    slot.wipe();
                }
                if let Ok(mut src) = source.try_lock() {
                    src.wipe();
                }
                let _ = cmd_tx.send(MediaCmd::Shutdown);
                drop(cmd_tx);
                // Give the timed-out MF worker a brief bounded window to exit without ever
                // blocking the Win32 UI thread indefinitely if a system codec call is wedged.
                let deadline = Instant::now() + Duration::from_millis(250);
                while !worker.is_finished() && Instant::now() < deadline {
                    if let Ok(mut src) = source.try_lock() {
                        src.wipe();
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                if worker.is_finished() {
                    let _ = worker.join();
                } else {
                    drop(worker);
                }
                if let Ok(mut src) = source.try_lock() {
                    src.wipe();
                }
                Err(String::from(viewer_ui::mf_err_init_timeout(active_lang())))
            }
        }
    }

    /// Returns static stream metadata (`display_name`, dimensions, duration, audio rate).
    #[must_use]
    pub const fn info(&self) -> &MediaStreamInfo {
        &self.info
    }

    /// Starts or resumes playback.
    pub fn play(&self) {
        self.atomics.playing.store(true, Ordering::Release);
        if let Some(ref tx) = self.cmd_tx {
            let _ = tx.send(MediaCmd::Play);
        }
    }

    /// Pauses playback and flushes/zeroizes active audio buffers.
    pub fn pause(&self) {
        self.atomics.playing.store(false, Ordering::Release);
        if let Some(ref tx) = self.cmd_tx {
            let _ = tx.send(MediaCmd::Pause);
        }
    }

    /// Pauses playback AND immediately zeroes both decoded video frame and audio sink buffers
    /// (invoked on Privacy Curtain, focus loss, and `WTS_SESSION_LOCK`).
    pub fn pause_and_wipe_buffers(&self) {
        self.atomics.playing.store(false, Ordering::Release);
        if let Ok(mut slot) = self.frame_slot.lock() {
            slot.wipe();
        }
        if let Some(ref tx) = self.cmd_tx {
            let _ = tx.send(MediaCmd::PauseAndWipe);
        }
    }

    /// Re-decodes the video frame at the current playback position after dismissing a curtain.
    pub fn refresh_current_frame(&self) {
        let pos = self.atomics.position_ms.load(Ordering::Acquire);
        let seek_gen = self
            .atomics
            .seek_gen
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        if let Some(ref tx) = self.cmd_tx {
            let _ = tx.send(MediaCmd::SeekMs(pos, seek_gen));
        }
    }

    /// Toggles between playing and paused states (`Space`).
    pub fn toggle_play_pause(&self) {
        if self.atomics.playing.load(Ordering::Acquire) {
            self.pause();
        } else {
            self.play();
        }
    }

    /// Seeks immediately to `target_ms` (clamped to `[0, duration_ms]`).
    pub fn seek_ms(&self, target_ms: u64) {
        let dur = self.atomics.duration_ms.load(Ordering::Relaxed);
        let clamped = if dur > 0 {
            target_ms.min(dur)
        } else {
            target_ms
        };
        let seek_gen = self
            .atomics
            .seek_gen
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        self.atomics.position_ms.store(clamped, Ordering::Release);
        if let Some(ref tx) = self.cmd_tx {
            let _ = tx.send(MediaCmd::SeekMs(clamped, seek_gen));
        }
    }

    /// Seeks relative to current position by `delta_ms`.
    pub fn seek_relative_ms(&self, delta_ms: i64) {
        let cur = i128::from(self.atomics.position_ms.load(Ordering::Relaxed));
        let next = (cur + i128::from(delta_ms)).max(0);
        let target = u64::try_from(next).unwrap_or(0);
        self.seek_ms(target);
    }

    /// Sets playback volume (`0..=100`).
    pub fn set_volume(&self, volume_pct: u8) {
        let clamped = volume_pct.min(100);
        self.atomics.volume_pct.store(clamped, Ordering::Release);
    }

    /// Adjusts volume by `delta` (`-100..=100`).
    pub fn adjust_volume(&self, delta: i16) {
        let cur = i16::from(self.atomics.volume_pct.load(Ordering::Acquire));
        let next = u8::try_from((cur + delta).clamp(0, 100)).unwrap_or(0);
        self.set_volume(next);
    }

    /// Toggles mute on/off.
    pub fn toggle_mute(&self) {
        let next = !self.atomics.muted.load(Ordering::Acquire);
        self.atomics.muted.store(next, Ordering::Release);
        if let Some(ref tx) = self.cmd_tx {
            let _ = tx.send(MediaCmd::MuteChanged);
        }
    }

    /// Sets playback speed (`0.5x..2.0x`).
    pub fn set_speed(&self, speed: PlaybackSpeed) {
        self.atomics
            .speed_pct
            .store(speed.percent(), Ordering::Release);
        if let Some(ref tx) = self.cmd_tx {
            let _ = tx.send(MediaCmd::SpeedChanged);
        }
    }

    /// Cycles playback speed (`0.5x -> 0.75x -> 1.0x -> 1.25x -> 1.5x -> 2.0x -> 0.5x`).
    #[must_use]
    pub fn cycle_speed(&self) -> PlaybackSpeed {
        let cur = PlaybackSpeed::from_percent(self.atomics.speed_pct.load(Ordering::Acquire));
        let next = cur.next();
        self.set_speed(next);
        next
    }

    /// Returns `true` and clears the flag when a new video frame or playback tick needs repaint.
    #[must_use]
    pub fn take_needs_repaint(&self) -> bool {
        self.atomics.frame_dirty.swap(false, Ordering::AcqRel)
            || self.atomics.playing.load(Ordering::Acquire)
    }

    /// Returns an observable read-only snapshot of playback progress, buffers, and controls.
    #[must_use]
    pub fn snapshot(&self) -> MediaPlayerSnapshot {
        let frame_bytes = self.frame_slot.lock().map_or(0, |slot| slot.bgra.len());
        MediaPlayerSnapshot {
            loaded: true,
            playing: self.atomics.playing.load(Ordering::Acquire),
            muted: self.atomics.muted.load(Ordering::Relaxed),
            caps: self.info.caps,
            source_kind: self.info.source_kind,
            video_dims: self.info.video_dims,
            video_frame_bytes: frame_bytes,
            video_frames_decoded: self.atomics.video_frames_decoded.load(Ordering::Relaxed),
            audio_samples_decoded: self.atomics.audio_samples_decoded.load(Ordering::Relaxed),
            position_ms: self.atomics.position_ms.load(Ordering::Relaxed),
            duration_ms: self.atomics.duration_ms.load(Ordering::Relaxed),
            volume_pct: self.atomics.volume_pct.load(Ordering::Relaxed),
            speed: PlaybackSpeed::from_percent(self.atomics.speed_pct.load(Ordering::Relaxed)),
        }
    }

    /// Immediately stops playback, zeroes video/audio RAM and shared [`SecureMediaSource`]
    /// strictly BEFORE joining, aborts the underlying stream, closes `IMFByteStream`, and waits
    /// strictly up to [`WIPE_CLOSE_JOIN_TIMEOUT`] (`CRT6-M3` / `CRT7-M4`).
    pub fn wipe_and_close(&mut self) {
        self.atomics.playing.store(false, Ordering::Release);
        self.aborted.store(true, Ordering::Release);
        // CRT6-M3 / CRT7-M4: Wipe decoded RGB32 pixels AND shared `SecureMediaSource` keys/payload
        // strictly BEFORE bounded worker join so a wedged codec never delays secret erasure.
        if let Ok(mut slot) = self.frame_slot.lock() {
            slot.wipe();
        }
        if let Ok(mut src) = self.source.try_lock() {
            src.wipe();
        }
        if let Some(tx) = self.cmd_tx.take() {
            let _ = tx.send(MediaCmd::Shutdown);
        }
        if let Some(handle) = self.worker.take() {
            let deadline = Instant::now() + WIPE_CLOSE_JOIN_TIMEOUT;
            while !handle.is_finished() && Instant::now() < deadline {
                if let Ok(mut src) = self.source.try_lock() {
                    src.wipe();
                }
                thread::sleep(Duration::from_millis(10));
            }
            if handle.is_finished() {
                let _ = handle.join();
            } else {
                // Cleanly detach only after `frame_slot.wipe()`, `aborted = true`, and
                // `source.try_lock().wipe()` have already scrubbed RAM.
                drop(handle);
            }
        }
        if let Ok(mut src) = self.source.try_lock() {
            src.wipe();
        }
        if let Ok(mut slot) = self.frame_slot.lock() {
            slot.wipe();
        }
    }
}

impl Drop for MediaPlayerSession {
    fn drop(&mut self) {
        self.wipe_and_close();
    }
}

// ---------------------------------------------------------------------------
// Zero-trace GDI video/audio canvas & interactive scrub/transport bar
// ---------------------------------------------------------------------------

/// Computed hit-test rectangles inside the media viewer canvas.
#[derive(Clone, Copy)]
pub struct MediaTransportRects {
    pub video_area: RECT,
    pub transport_bar: RECT,
    pub scrub_track: RECT,
}

/// Computes the video display area and bottom transport/scrub bar inside `canvas`.
#[must_use]
pub fn compute_media_transport_rects(canvas: RECT, dpi: u32) -> MediaTransportRects {
    let cw = rect_w(canvas).max(1);
    let ch = rect_h(canvas).max(1);
    let bar_h = scale_px(TRANSPORT_BAR_LOGICAL_H, dpi).min(ch / 2).max(36);
    let video_h = (ch - bar_h).max(1);
    let video_area = rect_xywh(canvas.left, canvas.top, cw, video_h);
    let transport_bar = rect_xywh(canvas.left, video_area.bottom, cw, ch - video_h);
    let pad_x = scale_px(16, dpi);
    let track_h = scale_px(10, dpi).max(6);
    let track_y = transport_bar.top + scale_px(12, dpi);
    let scrub_track = rect_xywh(
        transport_bar.left + pad_x,
        track_y,
        (cw - pad_x * 2).max(1),
        track_h,
    );
    MediaTransportRects {
        video_area,
        transport_bar,
        scrub_track,
    }
}

/// Maps an X coordinate on `scrub_track` into a target timestamp in milliseconds.
#[must_use]
pub fn scrub_x_to_ms(track: RECT, x: i32, duration_ms: u64) -> u64 {
    let w = rect_w(track);
    if w <= 0 || duration_ms == 0 {
        return 0;
    }
    let rel = (x - track.left).clamp(0, w);
    let rel_u64 = u64::try_from(rel).unwrap_or(0);
    let w_u64 = u64::try_from(w).unwrap_or(1);
    duration_ms.saturating_mul(rel_u64) / w_u64
}

/// Formats milliseconds as `MM:SS` or `HH:MM:SS`.
#[must_use]
pub fn format_duration_ms(ms: u64) -> String {
    let total_sec = ms / 1_000;
    let hours = total_sec / 3_600;
    let mins = (total_sec % 3_600) / 60;
    let secs = total_sec % 60;
    if hours > 0 {
        format!("{hours}:{mins:02}:{secs:02}")
    } else {
        format!("{mins:02}:{secs:02}")
    }
}

/// Paints the current video frame (or zero-trace audio playback card) + scrub/transport bar into
/// `hdc` using a double-buffered 32-bpp DIB that is scrubbed immediately after `BitBlt`.
///
/// # Safety
/// `hdc` must be a valid Win32 device context owned by the current paint cycle.
pub unsafe fn paint_media_canvas(
    hdc: HDC,
    canvas: RECT,
    session: &MediaPlayerSession,
    theme: &ThemeResources,
    fullscreen: bool,
) {
    let cw = rect_w(canvas);
    let ch = rect_h(canvas);
    if cw <= 0 || ch <= 0 {
        return;
    }

    let rects = compute_media_transport_rects(canvas, theme.dpi);
    let snap = session.snapshot();

    // Double-buffer via `ScrubbedDib` (`BLK10-EXT-04`, `KB-11-07`): validates `CreateDIBSection`,
    // `dib_bits != null`, and `SelectObject` failure, then deterministically executes `GdiFlush()`
    // before zeroizing every DIB pixel byte in `Drop`.
    let Some(mut dib) = ScrubbedDib::new(hdc, cw, ch) else {
        return;
    };

    let local_video = rect_xywh(0, 0, cw, rect_h(rects.video_area));
    let local_bar = rect_xywh(0, local_video.bottom, cw, rect_h(rects.transport_bar));
    let local_track = rect_xywh(
        rects.scrub_track.left - canvas.left,
        rects.scrub_track.top - canvas.top,
        rect_w(rects.scrub_track),
        rect_h(rects.scrub_track),
    );

    // SAFETY: Paints video/audio card + transport controls strictly into `ScrubbedDib::hdc()` and
    // blits to `hdc`; `ScrubbedDib::drop` runs `GdiFlush()` before zeroizing pixels and releasing GDI.
    unsafe {
        let mem_dc = dib.hdc();
        fill_solid(mem_dc, local_video, 0x0010_1014);
        if snap.caps.has_video {
            paint_video_frame(mem_dc, local_video, &session.frame_slot);
        } else {
            paint_audio_card(mem_dc, local_video, session.info(), &snap, theme);
        }
        paint_transport_bar(mem_dc, local_bar, local_track, &snap, theme, fullscreen);
        dib.present_to(hdc, canvas.left, canvas.top);
    }
}

/// # Safety
/// `hdc` must be a valid offscreen GDI device context owned by the active paint cycle.
unsafe fn paint_video_frame(hdc: HDC, area: RECT, frame_slot: &Arc<Mutex<VideoFrameSlot>>) {
    let Ok(slot) = frame_slot.lock() else {
        return;
    };
    if slot.width == 0 || slot.height == 0 || slot.bgra.is_empty() {
        return;
    }
    let aw = rect_w(area).max(1);
    let ah = rect_h(area).max(1);
    let frame_w = i64::from(slot.width);
    let frame_h = i64::from(slot.height);
    let box_w = i64::from(aw);
    let box_h = i64::from(ah);

    let (dst_w, dst_h) = if frame_w * box_h >= frame_h * box_w {
        let w = aw;
        let h = i32::try_from((frame_h * box_w / frame_w).max(1)).unwrap_or(ah);
        (w, h)
    } else {
        let h = ah;
        let w = i32::try_from((frame_w * box_h / frame_h).max(1)).unwrap_or(aw);
        (w, h)
    };
    let dst_x = area.left + (aw - dst_w) / 2;
    let dst_y = area.top + (ah - dst_h) / 2;

    let bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: u32::try_from(core::mem::size_of::<BITMAPINFOHEADER>()).unwrap_or(40),
            biWidth: i32::try_from(slot.width).unwrap_or(0),
            biHeight: -i32::try_from(slot.height).unwrap_or(0),
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 0,
            biClrImportant: 0,
        },
        bmiColors: [RGBQUAD {
            rgbBlue: 0,
            rgbGreen: 0,
            rgbRed: 0,
            rgbReserved: 0,
        }],
    };
    // SAFETY: Blits top-down BGRA32 video frame into the temporary memory DC with aspect ratio kept.
    unsafe {
        let _ = SetStretchBltMode(hdc, HALFTONE);
        let _ = SetBrushOrgEx(hdc, 0, 0, ptr::null_mut());
        let _ = StretchDIBits(
            hdc,
            dst_x,
            dst_y,
            dst_w,
            dst_h,
            0,
            0,
            i32::try_from(slot.width).unwrap_or(0),
            i32::try_from(slot.height).unwrap_or(0),
            slot.bgra.as_ptr().cast(),
            ptr::from_ref(&bmi),
            DIB_RGB_COLORS,
            SRCCOPY,
        );
    }
}

/// # Safety
/// `hdc` must be a valid offscreen GDI device context and `theme` fonts must be live.
unsafe fn paint_audio_card(
    hdc: HDC,
    area: RECT,
    info: &MediaStreamInfo,
    snap: &MediaPlayerSnapshot,
    theme: &ThemeResources,
) {
    let p = &theme.palette;
    let card_w = scale_px(520, theme.dpi)
        .min(rect_w(area) - scale_px(32, theme.dpi))
        .max(200);
    let card_h = scale_px(180, theme.dpi)
        .min(rect_h(area) - scale_px(24, theme.dpi))
        .max(100);
    let cx = area.left + (rect_w(area) - card_w) / 2;
    let cy = area.top + (rect_h(area) - card_h) / 2;
    let card = rect_xywh(cx, cy, card_w, card_h);

    // SAFETY: Draws clean dark audio metadata card strictly into offscreen `hdc`.
    unsafe {
        fill_solid(hdc, card, p.card_bg);
        let _ = SetBkMode(hdc, i32::try_from(TRANSPARENT).unwrap_or(1));

        let title_rc = rect_xywh(cx + 16, cy + 20, card_w - 32, scale_px(30, theme.dpi));
        draw_text_aligned(
            hdc,
            title_rc,
            &info.display_name,
            theme.font_section,
            p.text_primary,
            TextHAlign::Center,
        );

        let state_lbl = if snap.playing {
            viewer_ui::mf_audio_playing(theme.lang)
        } else {
            viewer_ui::mf_audio_paused(theme.lang)
        };
        let state_rc = rect_xywh(
            cx + 16,
            title_rc.bottom + 8,
            card_w - 32,
            scale_px(26, theme.dpi),
        );
        draw_text_aligned(
            hdc,
            state_rc,
            state_lbl,
            theme.font_body,
            p.accent,
            TextHAlign::Center,
        );

        let tech = viewer_ui::mf_format_audio_tech(
            info.audio_sample_rate,
            info.audio_channels,
            matches!(info.source_kind, MediaSourceKind::RandomAccess),
            theme.lang,
        );
        let tech_rc = rect_xywh(
            cx + 16,
            state_rc.bottom + 12,
            card_w - 32,
            scale_px(24, theme.dpi),
        );
        draw_text_aligned(
            hdc,
            tech_rc,
            &tech,
            theme.font_small,
            p.text_muted,
            TextHAlign::Center,
        );
    }
}

/// # Safety
/// `hdc` must be a valid offscreen GDI device context and `theme` fonts must be live.
unsafe fn paint_transport_bar(
    hdc: HDC,
    bar: RECT,
    track: RECT,
    snap: &MediaPlayerSnapshot,
    theme: &ThemeResources,
    fullscreen: bool,
) {
    let p = &theme.palette;
    // SAFETY: Draws bottom scrub bar and playback metrics strictly into offscreen `hdc`.
    unsafe {
        fill_solid(hdc, bar, p.secondary_bg);
        fill_solid(hdc, track, p.border);

        let tw = u64::try_from(rect_w(track).max(0)).unwrap_or(0);
        let fill_w = tw
            .saturating_mul(snap.position_ms.min(snap.duration_ms))
            .checked_div(snap.duration_ms)
            .and_then(|v| i32::try_from(v).ok())
            .unwrap_or(0);
        if fill_w > 0 {
            let filled_rc = rect_xywh(track.left, track.top, fill_w, rect_h(track));
            fill_solid(hdc, filled_rc, p.accent);
        }

        let _ = SetBkMode(hdc, i32::try_from(TRANSPARENT).unwrap_or(1));
        let info_top = track.bottom + scale_px(6, theme.dpi);
        let info_h = (bar.bottom - info_top).max(16);
        let left_rc = rect_xywh(track.left, info_top, rect_w(track) / 2, info_h);
        let right_rc = rect_xywh(
            track.left + rect_w(track) / 2,
            info_top,
            rect_w(track) - rect_w(track) / 2,
            info_h,
        );

        let pos_s = format_duration_ms(snap.position_ms);
        let dur_s = format_duration_ms(snap.duration_ms);
        let left_text =
            viewer_ui::mf_format_transport_left(snap.playing, &pos_s, &dur_s, theme.lang);
        draw_text_aligned(
            hdc,
            left_rc,
            &left_text,
            theme.font_small,
            p.text_primary,
            TextHAlign::Left,
        );

        let right_text = viewer_ui::mf_format_transport_right(
            snap.muted,
            snap.volume_pct,
            snap.speed.label(),
            fullscreen,
            theme.lang,
        );
        draw_text_aligned(
            hdc,
            right_rc,
            &right_text,
            theme.font_small,
            p.text_muted,
            TextHAlign::Right,
        );
    }
}

/// # Safety
/// `hdc` must be a valid GDI device context owned by the active paint cycle.
unsafe fn fill_solid(hdc: HDC, rc: RECT, color: u32) {
    // SAFETY: Creates and immediately deletes a solid GDI brush.
    unsafe {
        let brush = CreateSolidBrush(color);
        if !brush.is_null() {
            let _ = FillRect(hdc, ptr::from_ref(&rc), brush);
            let _ = DeleteObject(brush.cast());
        }
    }
}

/// # Safety
/// `hdc` must be a valid GDI device context and `font` a live `HFONT`.
unsafe fn draw_text_aligned(
    hdc: HDC,
    rc: RECT,
    text: &str,
    font: HFONT,
    color: u32,
    align: TextHAlign,
) {
    // SAFETY: Draws strictly via zeroizing `ExtTextOutW(..., ETO_CLIPPED, ...)` without `DT_END_ELLIPSIS`.
    unsafe {
        draw_zeroizing_single_line(hdc, rc, text, font, color, align);
    }
}

#[cfg(test)]
pub(crate) mod test_media_gen {
    /// Generates a valid 16-bit mono PCM WAV clip in RAM (`0` disk writes).
    pub(crate) fn make_wav_pcm16(sample_rate: u32, duration_ms: u32) -> Vec<u8> {
        let num_samples = (sample_rate as u64 * u64::from(duration_ms) / 1_000) as usize;
        let data_bytes = (num_samples * 2) as u32;
        let riff_size = 36 + data_bytes;
        let mut out = Vec::with_capacity((44 + data_bytes) as usize);
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&riff_size.to_le_bytes());
        out.extend_from_slice(b"WAVE");
        out.extend_from_slice(b"fmt ");
        out.extend_from_slice(&16u32.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes()); // PCM
        out.extend_from_slice(&1u16.to_le_bytes()); // mono
        out.extend_from_slice(&sample_rate.to_le_bytes());
        out.extend_from_slice(&(sample_rate * 2).to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes()); // block align
        out.extend_from_slice(&16u16.to_le_bytes()); // bits per sample
        out.extend_from_slice(b"data");
        out.extend_from_slice(&data_bytes.to_le_bytes());
        for i in 0..num_samples {
            // Simple quiet square/triangle tone in RAM.
            let phase = (i % 64) as i16;
            let sample = (phase - 32) * 20;
            out.extend_from_slice(&sample.to_le_bytes());
        }
        out
    }

    /// Generates a valid uncompressed BI_RGB24 RIFF AVI video clip in RAM for Media Foundation tests.
    pub(crate) fn make_uncompressed_avi(width: u32, height: u32, frames: u32, fps: u32) -> Vec<u8> {
        let row_stride = ((width * 3) + 3) & !3;
        let frame_bytes = row_stride * height;
        let us_per_frame = 1_000_000 / fps.max(1);

        // Build movi list payload.
        let mut movi_body = Vec::new();
        movi_body.extend_from_slice(b"movi");
        let mut idx_entries = Vec::new();
        let mut rel_off = 4u32;
        for f in 0..frames {
            movi_body.extend_from_slice(b"00db");
            movi_body.extend_from_slice(&frame_bytes.to_le_bytes());
            idx_entries.push((rel_off, frame_bytes));
            let b_val = ((f * 40) % 255) as u8;
            let g_val = ((80 + f * 30) % 255) as u8;
            let r_val = ((180 + f * 15) % 255) as u8;
            for _y in 0..height {
                for _x in 0..width {
                    movi_body.push(b_val);
                    movi_body.push(g_val);
                    movi_body.push(r_val);
                }
                for _pad in (width * 3)..row_stride {
                    movi_body.push(0);
                }
            }
            if frame_bytes % 2 == 1 {
                movi_body.push(0);
                rel_off += 8 + frame_bytes + 1;
            } else {
                rel_off += 8 + frame_bytes;
            }
        }

        // avih (56 bytes)
        let mut avih = Vec::with_capacity(56);
        avih.extend_from_slice(&us_per_frame.to_le_bytes());
        avih.extend_from_slice(&(frame_bytes * fps).to_le_bytes());
        avih.extend_from_slice(&0u32.to_le_bytes());
        avih.extend_from_slice(&0x10u32.to_le_bytes()); // AVIF_HASINDEX
        avih.extend_from_slice(&frames.to_le_bytes());
        avih.extend_from_slice(&0u32.to_le_bytes());
        avih.extend_from_slice(&1u32.to_le_bytes()); // 1 stream
        avih.extend_from_slice(&frame_bytes.to_le_bytes());
        avih.extend_from_slice(&width.to_le_bytes());
        avih.extend_from_slice(&height.to_le_bytes());
        avih.extend_from_slice(&[0u8; 16]);

        // strh (56 bytes)
        let mut strh = Vec::with_capacity(56);
        strh.extend_from_slice(b"vids");
        strh.extend_from_slice(b"DIB ");
        strh.extend_from_slice(&0u32.to_le_bytes());
        strh.extend_from_slice(&0u32.to_le_bytes());
        strh.extend_from_slice(&0u32.to_le_bytes());
        strh.extend_from_slice(&1u32.to_le_bytes()); // scale
        strh.extend_from_slice(&fps.to_le_bytes()); // rate
        strh.extend_from_slice(&0u32.to_le_bytes());
        strh.extend_from_slice(&frames.to_le_bytes());
        strh.extend_from_slice(&frame_bytes.to_le_bytes());
        strh.extend_from_slice(&0u32.to_le_bytes());
        strh.extend_from_slice(&0u32.to_le_bytes());
        strh.extend_from_slice(&0u16.to_le_bytes());
        strh.extend_from_slice(&0u16.to_le_bytes());
        strh.extend_from_slice(&(width as u16).to_le_bytes());
        strh.extend_from_slice(&(height as u16).to_le_bytes());

        // strf BITMAPINFOHEADER (40 bytes)
        let mut strf = Vec::with_capacity(40);
        strf.extend_from_slice(&40u32.to_le_bytes());
        strf.extend_from_slice(&(width as i32).to_le_bytes());
        strf.extend_from_slice(&(height as i32).to_le_bytes());
        strf.extend_from_slice(&1u16.to_le_bytes());
        strf.extend_from_slice(&24u16.to_le_bytes());
        strf.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
        strf.extend_from_slice(&frame_bytes.to_le_bytes());
        strf.extend_from_slice(&0i32.to_le_bytes());
        strf.extend_from_slice(&0i32.to_le_bytes());
        strf.extend_from_slice(&0u32.to_le_bytes());
        strf.extend_from_slice(&0u32.to_le_bytes());

        // LIST strl
        let mut strl = Vec::new();
        strl.extend_from_slice(b"strl");
        strl.extend_from_slice(b"strh");
        strl.extend_from_slice(&(strh.len() as u32).to_le_bytes());
        strl.extend_from_slice(&strh);
        strl.extend_from_slice(b"strf");
        strl.extend_from_slice(&(strf.len() as u32).to_le_bytes());
        strl.extend_from_slice(&strf);

        // LIST hdrl
        let mut hdrl = Vec::new();
        hdrl.extend_from_slice(b"hdrl");
        hdrl.extend_from_slice(b"avih");
        hdrl.extend_from_slice(&(avih.len() as u32).to_le_bytes());
        hdrl.extend_from_slice(&avih);
        hdrl.extend_from_slice(b"LIST");
        hdrl.extend_from_slice(&(strl.len() as u32).to_le_bytes());
        hdrl.extend_from_slice(&strl);

        // idx1
        let mut idx1 = Vec::with_capacity(idx_entries.len() * 16);
        for (off, sz) in idx_entries {
            idx1.extend_from_slice(b"00db");
            idx1.extend_from_slice(&0x10u32.to_le_bytes()); // AVIIF_KEYFRAME
            idx1.extend_from_slice(&off.to_le_bytes());
            idx1.extend_from_slice(&sz.to_le_bytes());
        }

        let mut avi_body = Vec::new();
        avi_body.extend_from_slice(b"AVI ");
        avi_body.extend_from_slice(b"LIST");
        avi_body.extend_from_slice(&(hdrl.len() as u32).to_le_bytes());
        avi_body.extend_from_slice(&hdrl);
        avi_body.extend_from_slice(b"LIST");
        avi_body.extend_from_slice(&(movi_body.len() as u32).to_le_bytes());
        avi_body.extend_from_slice(&movi_body);
        avi_body.extend_from_slice(b"idx1");
        avi_body.extend_from_slice(&(idx1.len() as u32).to_le_bytes());
        avi_body.extend_from_slice(&idx1);

        let mut riff = Vec::with_capacity(8 + avi_body.len());
        riff.extend_from_slice(b"RIFF");
        riff.extend_from_slice(&(avi_body.len() as u32).to_le_bytes());
        riff.extend_from_slice(&avi_body);
        riff
    }
}

#[cfg(test)]
mod tests {
    use super::test_media_gen::{make_uncompressed_avi, make_wav_pcm16};
    use super::*;
    use pccryptor_core::encrypt_bytes_to_tfs2_atomic;
    use tempfile::tempdir;

    #[test]
    fn mf_custom_bytestream_streams_encrypted_wav_audio_seek_controls_and_wipes() {
        let dir = tempdir().expect("tempdir");
        let wav = make_wav_pcm16(22_050, 800);
        let enc_path = dir.path().join("voice_note.wav.enc");
        let pw = b"blk06c-wav-stream-pass";
        encrypt_bytes_to_tfs2_atomic(&wav, &enc_path, pw, false, None).expect("encrypt wav");

        let reader = SecureRandomAccessReader::open(&enc_path, pw, None).expect("open reader");
        let mut session = MediaPlayerSession::open(
            SecureMediaInput::RandomAccess(reader),
            Zeroizing::new(String::from("voice_note.wav")),
            ContentKind::Audio,
        )
        .expect("open MF audio session");

        let s0 = session.snapshot();
        assert!(s0.loaded);
        assert!(s0.caps.has_audio);
        assert!(!s0.caps.has_video);
        assert!(s0.is_streaming_random_access());
        assert!(s0.duration_ms >= 600, "duration_ms={}", s0.duration_ms);

        session.set_volume(60);
        session.toggle_mute();
        session.set_speed(PlaybackSpeed::X1_50);
        session.seek_ms(300);
        let s1 = session.snapshot();
        assert_eq!(s1.volume_pct, 60);
        assert!(s1.muted);
        assert_eq!(s1.speed, PlaybackSpeed::X1_50);
        assert!(s1.position_ms >= 250);

        session.play();
        thread::sleep(Duration::from_millis(180));
        let s2 = session.snapshot();
        assert!(s2.audio_samples_decoded > 0);

        session.wipe_and_close();
        let s3 = session.snapshot();
        assert!(!s3.playing);
        assert_eq!(s3.video_frame_bytes, 0);
    }

    #[test]
    fn mf_custom_bytestream_decodes_encrypted_avi_video_frames_and_wipes() {
        let dir = tempdir().expect("tempdir");
        let avi = make_uncompressed_avi(64, 48, 12, 12);
        let enc_path = dir.path().join("sample.avi.enc");
        let pw = b"blk06c-avi-stream-pass";
        encrypt_bytes_to_tfs2_atomic(&avi, &enc_path, pw, false, None).expect("encrypt avi");

        let reader = SecureRandomAccessReader::open(&enc_path, pw, None).expect("open reader");
        let mut session = MediaPlayerSession::open(
            SecureMediaInput::RandomAccess(reader),
            Zeroizing::new(String::from("sample.avi")),
            ContentKind::Video,
        )
        .expect("open MF video session");

        let s0 = session.snapshot();
        assert!(s0.loaded);
        assert!(s0.caps.has_video);
        assert_eq!(s0.video_dims, (64, 48));
        assert_eq!(s0.video_frame_bytes, 64 * 48 * 4);
        assert!(s0.video_frames_decoded >= 1);

        session.seek_ms(400);
        session.play();
        thread::sleep(Duration::from_millis(200));
        assert!(session.snapshot().video_frames_decoded >= 2);

        session.wipe_and_close();
        assert_eq!(session.snapshot().video_frame_bytes, 0);
    }

    #[test]
    fn mf_rejects_unsupported_codec_bytes_honestly_in_russian() {
        let garbage = LockedBytes::from_slice(b"NOT_A_VALID_MEDIA_CONTAINER_BYTES_1234567890");
        let res = MediaPlayerSession::open(
            SecureMediaInput::LockedMemory(garbage),
            Zeroizing::new(String::from("secret_inner_rare_codec.mkv")),
            ContentKind::Video,
        );
        let err = match res {
            Ok(_) => panic!("garbage bytes must fail MF open"),
            Err(msg) => msg,
        };
        assert!(err.contains("Windows Media Foundation"));
        assert!(err.contains("MKV"));
        assert!(
            !err.contains("secret_inner_rare_codec"),
            "codec error must never leak decrypted inner filename: {err:?}"
        );
    }

    #[test]
    fn ext_final_10_sample_copy_zeroizes_mf_media_buffer_before_unlock() {
        use std::sync::atomic::AtomicBool;

        #[repr(C)]
        struct MockBufferVtbl {
            qi: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HResult,
            add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
            release: unsafe extern "system" fn(*mut c_void) -> u32,
            lock:
                unsafe extern "system" fn(*mut c_void, *mut *mut u8, *mut u32, *mut u32) -> HResult,
            unlock: unsafe extern "system" fn(*mut c_void) -> HResult,
        }

        #[repr(C)]
        struct MockBuffer {
            vtbl: *const MockBufferVtbl,
            data: [u8; 32],
            unlocked_after_zero: AtomicBool,
        }

        unsafe extern "system" fn buf_qi(
            _this: *mut c_void,
            _riid: *const Guid,
            _ppv: *mut *mut c_void,
        ) -> HResult {
            E_NOINTERFACE
        }
        unsafe extern "system" fn buf_add_ref(_this: *mut c_void) -> u32 {
            1
        }
        unsafe extern "system" fn buf_release(_this: *mut c_void) -> u32 {
            1
        }
        unsafe extern "system" fn buf_lock(
            this: *mut c_void,
            ppb: *mut *mut u8,
            pcb_max: *mut u32,
            pcb_cur: *mut u32,
        ) -> HResult {
            // SAFETY: Valid mock `MockBuffer` pointer in unit test.
            unsafe {
                let b = &mut *this.cast::<MockBuffer>();
                *ppb = b.data.as_mut_ptr();
                *pcb_max = u32::try_from(b.data.len()).unwrap_or(0);
                *pcb_cur = u32::try_from(b.data.len()).unwrap_or(0);
            }
            S_OK
        }
        unsafe extern "system" fn buf_unlock(this: *mut c_void) -> HResult {
            // SAFETY: Verifies `data` was already volatile-zeroed strictly BEFORE `Unlock()`.
            unsafe {
                let b = &*this.cast::<MockBuffer>();
                let all_zero = b.data.iter().all(|&byte| byte == 0);
                b.unlocked_after_zero.store(all_zero, Ordering::SeqCst);
            }
            S_OK
        }

        static MOCK_BUF_VTBL: MockBufferVtbl = MockBufferVtbl {
            qi: buf_qi,
            add_ref: buf_add_ref,
            release: buf_release,
            lock: buf_lock,
            unlock: buf_unlock,
        };

        #[repr(C)]
        struct MockSample {
            vtbl: *const [*const c_void; 42],
            buf: *mut MockBuffer,
        }

        unsafe extern "system" fn sample_convert_to_contiguous(
            this: *mut c_void,
            out_buf: *mut *mut c_void,
        ) -> HResult {
            // SAFETY: Valid mock `MockSample` pointer in unit test.
            unsafe {
                *out_buf = (*this.cast::<MockSample>()).buf.cast();
            }
            S_OK
        }

        let mut mock_buf = MockBuffer {
            vtbl: ptr::addr_of!(MOCK_BUF_VTBL),
            data: *b"EXT_FINAL_10_SECRET_RGB32_FRAME!",
            unlocked_after_zero: AtomicBool::new(false),
        };
        let mut vtbl_slots = [ptr::null::<c_void>(); 42];
        vtbl_slots[1] = buf_add_ref as *const c_void;
        vtbl_slots[2] = buf_release as *const c_void;
        vtbl_slots[41] = sample_convert_to_contiguous as *const c_void;
        let mut mock_sample = MockSample {
            vtbl: ptr::addr_of!(vtbl_slots),
            buf: ptr::from_mut(&mut mock_buf),
        };
        let mut sample_guard =
            ScrubbedMfSample::new(ComPtr(ptr::from_mut(&mut mock_sample).cast()));

        let copied = sample_copy_to_zeroizing(&mut sample_guard, 64).expect("copy sample");
        assert_eq!(copied.as_slice(), b"EXT_FINAL_10_SECRET_RGB32_FRAME!");
        assert!(
            mock_buf.unlocked_after_zero.load(Ordering::SeqCst),
            "EXT-FINAL-10: IMFMediaBuffer memory must be zeroized strictly BEFORE Unlock()"
        );
        assert!(mock_buf.data.iter().all(|&b| b == 0));
    }

    #[test]
    fn kb_12_02_dropping_scrubbed_mf_sample_early_zeroizes_all_buffers_and_clamps_max_len() {
        #[repr(C)]
        struct EarlyDropBufVtbl {
            qi: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HResult,
            add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
            release: unsafe extern "system" fn(*mut c_void) -> u32,
            lock:
                unsafe extern "system" fn(*mut c_void, *mut *mut u8, *mut u32, *mut u32) -> HResult,
            unlock: unsafe extern "system" fn(*mut c_void) -> HResult,
            get_cur_len: unsafe extern "system" fn(*mut c_void, *mut u32) -> HResult,
            set_cur_len: unsafe extern "system" fn(*mut c_void, u32) -> HResult,
            get_max_len: unsafe extern "system" fn(*mut c_void, *mut u32) -> HResult,
        }

        #[repr(C)]
        struct EarlyDropBuf {
            vtbl: *const EarlyDropBufVtbl,
            data: [u8; 24],
            reported_max: u32,
            reported_cur: u32,
            unlocked_after_zero: AtomicBool,
            released_after_zero: AtomicBool,
        }

        unsafe extern "system" fn ed_qi(
            _this: *mut c_void,
            _riid: *const Guid,
            _ppv: *mut *mut c_void,
        ) -> HResult {
            E_NOINTERFACE
        }
        unsafe extern "system" fn ed_add_ref(_this: *mut c_void) -> u32 {
            1
        }
        unsafe extern "system" fn ed_release(this: *mut c_void) -> u32 {
            // SAFETY: Valid test `EarlyDropBuf` pointer.
            unsafe {
                let b = &*this.cast::<EarlyDropBuf>();
                let eff = usize::try_from(if b.reported_max > 0 {
                    b.reported_cur.min(b.reported_max)
                } else {
                    b.reported_cur
                })
                .unwrap_or(0);
                let zeroed = b.data[..eff].iter().all(|&x| x == 0);
                b.released_after_zero.store(zeroed, Ordering::SeqCst);
            }
            0
        }
        unsafe extern "system" fn ed_lock(
            this: *mut c_void,
            ppb: *mut *mut u8,
            pcb_max: *mut u32,
            pcb_cur: *mut u32,
        ) -> HResult {
            // SAFETY: Valid test `EarlyDropBuf` pointer.
            unsafe {
                let b = &mut *this.cast::<EarlyDropBuf>();
                *ppb = b.data.as_mut_ptr();
                *pcb_max = b.reported_max;
                *pcb_cur = b.reported_cur;
            }
            S_OK
        }
        unsafe extern "system" fn ed_unlock(this: *mut c_void) -> HResult {
            // SAFETY: Valid test `EarlyDropBuf` pointer.
            unsafe {
                let b = &*this.cast::<EarlyDropBuf>();
                let eff = usize::try_from(if b.reported_max > 0 {
                    b.reported_cur.min(b.reported_max)
                } else {
                    b.reported_cur
                })
                .unwrap_or(0);
                let zeroed = b.data[..eff].iter().all(|&x| x == 0);
                b.unlocked_after_zero.store(zeroed, Ordering::SeqCst);
            }
            S_OK
        }

        unsafe extern "system" fn ed_get_cur_len(this: *mut c_void, pcb: *mut u32) -> HResult {
            // SAFETY: Valid test `EarlyDropBuf` and non-null out pointer.
            unsafe {
                *pcb = (*this.cast::<EarlyDropBuf>()).reported_cur;
            }
            S_OK
        }
        unsafe extern "system" fn ed_set_cur_len(_this: *mut c_void, _cb: u32) -> HResult {
            S_OK
        }
        unsafe extern "system" fn ed_get_max_len(this: *mut c_void, pcb: *mut u32) -> HResult {
            // SAFETY: Valid test `EarlyDropBuf` and non-null out pointer.
            unsafe {
                *pcb = (*this.cast::<EarlyDropBuf>()).reported_max;
            }
            S_OK
        }

        static ED_BUF_VTBL: EarlyDropBufVtbl = EarlyDropBufVtbl {
            qi: ed_qi,
            add_ref: ed_add_ref,
            release: ed_release,
            lock: ed_lock,
            unlock: ed_unlock,
            get_cur_len: ed_get_cur_len,
            set_cur_len: ed_set_cur_len,
            get_max_len: ed_get_max_len,
        };

        #[repr(C)]
        struct MultiBufSample {
            vtbl: *const [*const c_void; 42],
            bufs: [*mut EarlyDropBuf; 2],
            sample_released_after_zero: AtomicBool,
        }

        unsafe extern "system" fn sample_rel(this: *mut c_void) -> u32 {
            // SAFETY: Valid test `MultiBufSample` pointer.
            unsafe {
                let s = &*this.cast::<MultiBufSample>();
                let b0 = &*s.bufs[0];
                let b1 = &*s.bufs[1];
                let ok0 = b0.data[..16].iter().all(|&x| x == 0);
                let ok1 = b1.data[..24].iter().all(|&x| x == 0);
                s.sample_released_after_zero
                    .store(ok0 && ok1, Ordering::SeqCst);
            }
            0
        }
        unsafe extern "system" fn sample_get_count(
            _this: *mut c_void,
            out_cnt: *mut u32,
        ) -> HResult {
            // SAFETY: Valid out pointer.
            unsafe {
                *out_cnt = 2;
            }
            S_OK
        }
        unsafe extern "system" fn sample_get_by_idx(
            this: *mut c_void,
            idx: u32,
            out_buf: *mut *mut c_void,
        ) -> HResult {
            // SAFETY: Valid test `MultiBufSample` pointer.
            unsafe {
                let s = &*this.cast::<MultiBufSample>();
                if let Some(&b) = s.bufs.get(usize::try_from(idx).unwrap_or(99)) {
                    *out_buf = b.cast();
                    S_OK
                } else {
                    E_FAIL
                }
            }
        }

        // Buffer 0 reports malformed `cur_len (24) > max_len (16)` — MUST clamp to 16 and leave
        // tail sentinel bytes [16..24] untouched (no out-of-bounds read/write).
        let mut buf0 = EarlyDropBuf {
            vtbl: ptr::addr_of!(ED_BUF_VTBL),
            data: *b"SECRET_FRAME_012SENTINEL",
            reported_max: 16,
            reported_cur: 24,
            unlocked_after_zero: AtomicBool::new(false),
            released_after_zero: AtomicBool::new(false),
        };
        let mut buf1 = EarlyDropBuf {
            vtbl: ptr::addr_of!(ED_BUF_VTBL),
            data: *b"SECRET_AUDIO_PCM_SAMPLE!",
            reported_max: 24,
            reported_cur: 24,
            unlocked_after_zero: AtomicBool::new(false),
            released_after_zero: AtomicBool::new(false),
        };
        let mut vtbl = [ptr::null::<c_void>(); 42];
        vtbl[1] = ed_add_ref as *const c_void;
        vtbl[2] = sample_rel as *const c_void;
        vtbl[39] = sample_get_count as *const c_void;
        vtbl[40] = sample_get_by_idx as *const c_void;

        let mut sample = MultiBufSample {
            vtbl: ptr::addr_of!(vtbl),
            bufs: [ptr::from_mut(&mut buf0), ptr::from_mut(&mut buf1)],
            sample_released_after_zero: AtomicBool::new(false),
        };

        // 1. Simulate early-return drop on PauseAndWipe / Panic Close / Seek WITHOUT calling
        //    `sample_copy_to_zeroizing`.
        {
            let _guard = ScrubbedMfSample::new(ComPtr(ptr::from_mut(&mut sample).cast()));
        }
        assert!(buf0.unlocked_after_zero.load(Ordering::SeqCst));
        assert!(buf0.released_after_zero.load(Ordering::SeqCst));
        assert!(buf1.unlocked_after_zero.load(Ordering::SeqCst));
        assert!(buf1.released_after_zero.load(Ordering::SeqCst));
        assert!(sample.sample_released_after_zero.load(Ordering::SeqCst));
        assert!(buf0.data[..16].iter().all(|&b| b == 0));
        assert_eq!(
            &buf0.data[16..24],
            b"SENTINEL",
            "max_len clamp must prevent reading/writing past reported max_len"
        );
        assert!(buf1.data.iter().all(|&b| b == 0));

        // 2. Also verify `sample_copy_to_zeroizing` clamps malformed `cur_len > max_len` BEFORE copy.
        buf0.data = *b"CLAMPED_16_BYTESGUARD_8B";
        buf1.data = *b"SECOND_BUF_24_BYTES_OK!!";
        let mut guard2 = ScrubbedMfSample::new(ComPtr(ptr::from_mut(&mut sample).cast()));
        let copied = sample_copy_to_zeroizing(&mut guard2, 128).expect("copy multi-buf");
        assert_eq!(
            copied.as_slice(),
            b"CLAMPED_16_BYTESSECOND_BUF_24_BYTES_OK!!"
        );
        // CRT6-L10: Pre-sized capacity matches summed effective buffer lengths (16 + 24 = 40 B)
        // with zero intermediate reallocations.
        assert_eq!(copied.capacity(), 40);
        assert_eq!(&buf0.data[16..24], b"GUARD_8B");
        assert!(buf0.data[..16].iter().all(|&b| b == 0));
        assert!(buf1.data.iter().all(|&b| b == 0));
    }

    #[test]
    fn ext_final_28_secure_bytestream_preserves_com_identity_across_imfattributes() {
        let api = MfApi::load().expect("load MF API");
        // SAFETY: Initializes MTA COM on test thread; balanced below if `hr_com >= 0`.
        let hr_com = unsafe {
            CoInitializeEx(
                ptr::null(),
                u32::try_from(COINIT_MULTITHREADED).unwrap_or(0),
            )
        };
        let com_ok = hr_com >= 0;
        // SAFETY: Startup MF runtime for `MFCreateAttributes` inside `create_secure_byte_stream`.
        assert!(unsafe { (api.startup)(MF_VERSION, MFSTARTUP_LITE) } >= 0);

        let shared_src = Arc::new(Mutex::new(SecureMediaSource::from_input(
            SecureMediaInput::LockedMemory(LockedBytes::from_slice(b"RIFF....WAVE")),
            Arc::new(AtomicBool::new(false)),
        )));
        let stream = create_secure_byte_stream(&api, shared_src, "clip.wav")
            .expect("create_secure_byte_stream");

        let qi_fn = |ptr_raw: *mut c_void, iid: &Guid| -> Result<ComPtr, HResult> {
            let mut out: *mut c_void = ptr::null_mut();
            // SAFETY: Standard COM slot 0 `IUnknown::QueryInterface`.
            let hr = unsafe {
                let vtbl = *(ptr_raw.cast::<*const *const c_void>());
                let f: unsafe extern "system" fn(
                    *mut c_void,
                    *const Guid,
                    *mut *mut c_void,
                ) -> HResult = core::mem::transmute(*vtbl);
                f(ptr_raw, ptr::from_ref(iid), ptr::from_mut(&mut out))
            };
            if hr >= 0 && !out.is_null() {
                Ok(ComPtr(out))
            } else {
                Err(hr)
            }
        };

        let unk_from_bs = qi_fn(stream.as_raw(), &IID_IUNKNOWN).expect("bs->QI(IUnknown)");
        let attrs_iface =
            qi_fn(stream.as_raw(), &IID_IMFATTRIBUTES).expect("bs->QI(IMFAttributes)");
        let unk_from_attrs =
            qi_fn(attrs_iface.as_raw(), &IID_IUNKNOWN).expect("attrs->QI(IUnknown)");
        let bs_from_attrs =
            qi_fn(attrs_iface.as_raw(), &IID_IMFBYTESTREAM).expect("attrs->QI(IMFByteStream)");

        // COM identity rule: IUnknown pointer MUST be identical from every interface!
        assert_eq!(
            unk_from_bs.as_raw(),
            unk_from_attrs.as_raw(),
            "EXT-FINAL-28: COM identity violation between IMFByteStream and IMFAttributes"
        );
        assert_eq!(bs_from_attrs.as_raw(), stream.as_raw());

        // Verify delegating IMFAttributes methods work cleanly (`GetCount` = slot 30).
        let mut count = 0u32;
        // SAFETY: `IMFAttributes::GetCount` is slot 30 on the returned `IMFAttributes` interface.
        let hr_cnt = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut u32) -> HResult =
                core::mem::transmute(attrs_iface.vtable_slot(30));
            f(attrs_iface.as_raw(), ptr::from_mut(&mut count))
        };
        assert!(hr_cnt >= 0);
        assert!(
            count >= 2,
            "delegated IMFAttributes must expose origin/content-type entries (count={count})"
        );

        drop(bs_from_attrs);
        drop(unk_from_attrs);
        drop(attrs_iface);
        drop(unk_from_bs);
        drop(stream);
        // SAFETY: Balances `MFStartup` and `CoInitializeEx` after all COM pointers dropped.
        unsafe {
            let _ = (api.shutdown)();
            if com_ok {
                CoUninitialize();
            }
        }
    }

    #[test]
    fn ext_p2_07_media_buffer_clamps_explicit_zero_max_len_and_unlocks_null_ptr() {
        #[repr(C)]
        struct MalformedBuf {
            vtbl: *const [*const c_void; 5],
            data: [u8; 24],
            mode: u8, // 0: max_len=0 cur_len=24, 1: hr=0 data_ptr=null, 2: leave max_len untouched cur_len=16
            unlock_calls: AtomicU32,
        }

        unsafe extern "system" fn mb_noop_addref(_this: *mut c_void) -> u32 {
            1
        }
        unsafe extern "system" fn mb_noop_release(_this: *mut c_void) -> u32 {
            0
        }
        unsafe extern "system" fn mb_lock(
            this: *mut c_void,
            ppb: *mut *mut u8,
            pmax: *mut u32,
            pcur: *mut u32,
        ) -> HResult {
            // SAFETY: Test mock pointer.
            unsafe {
                let b = &mut *this.cast::<MalformedBuf>();
                match b.mode {
                    0 => {
                        *ppb = b.data.as_mut_ptr();
                        *pmax = 0;
                        *pcur = 24;
                        0
                    }
                    1 => {
                        *ppb = ptr::null_mut();
                        *pmax = 24;
                        *pcur = 24;
                        0
                    }
                    _ => {
                        *ppb = b.data.as_mut_ptr();
                        // Deliberately leave `*pmax` untouched (must remain `u32::MAX`).
                        *pcur = 16;
                        0
                    }
                }
            }
        }
        unsafe extern "system" fn mb_unlock(this: *mut c_void) -> HResult {
            // SAFETY: Test mock pointer.
            unsafe {
                let b = &*this.cast::<MalformedBuf>();
                b.unlock_calls.fetch_add(1, Ordering::SeqCst);
            }
            0
        }

        let mb_vtbl: [*const c_void; 5] = [
            ptr::null(),
            mb_noop_addref as *const c_void,
            mb_noop_release as *const c_void,
            mb_lock as *const c_void,
            mb_unlock as *const c_void,
        ];

        // Case 1: explicit `*pcbMaxLength = 0` with `*pcbCurrentLength = 24` -> clamp to 0!
        let mut b0 = MalformedBuf {
            vtbl: ptr::addr_of!(mb_vtbl),
            data: *b"UNTOUCHED_24_BYTE_GUARD!",
            mode: 0,
            unlock_calls: AtomicU32::new(0),
        };
        let mut out0 = Zeroizing::new(Vec::new());
        let com0 = ComPtr(ptr::from_mut(&mut b0).cast());
        lock_copy_and_zeroize_media_buffer(&com0, Some(&mut out0), 64).expect("lock ok");
        drop(com0);
        assert!(out0.is_empty(), "EXT-P2-07: max_len=0 must clamp copy to 0");
        assert_eq!(
            &b0.data, b"UNTOUCHED_24_BYTE_GUARD!",
            "EXT-P2-07: max_len=0 must not read/write past 0 bytes"
        );
        assert_eq!(b0.unlock_calls.load(Ordering::SeqCst), 1);

        // Case 2: `hr_lock == 0` with `data_ptr == null` -> returns Err(E_FAIL) AND calls Unlock()!
        let mut b1 = MalformedBuf {
            vtbl: ptr::addr_of!(mb_vtbl),
            data: *b"NULL_PTR_24_BYTE_GUARD!!",
            mode: 1,
            unlock_calls: AtomicU32::new(0),
        };
        let mut out1 = Zeroizing::new(Vec::new());
        let com1 = ComPtr(ptr::from_mut(&mut b1).cast());
        let err = lock_copy_and_zeroize_media_buffer(&com1, Some(&mut out1), 64)
            .expect_err("null data_ptr must fail");
        drop(com1);
        assert_eq!(err, E_FAIL);
        assert_eq!(
            b1.unlock_calls.load(Ordering::SeqCst),
            1,
            "EXT-P2-07: Unlock() must be invoked when hr_lock >= 0 && data_ptr.is_null()"
        );

        // Case 3: provider leaves `pcbMaxLength` untouched -> initial `u32::MAX` allows full `cur_len`.
        let mut b2 = MalformedBuf {
            vtbl: ptr::addr_of!(mb_vtbl),
            data: *b"SIXTEEN_BYTES_OKGUARD_8B",
            mode: 2,
            unlock_calls: AtomicU32::new(0),
        };
        let mut out2 = Zeroizing::new(Vec::new());
        let com2 = ComPtr(ptr::from_mut(&mut b2).cast());
        lock_copy_and_zeroize_media_buffer(&com2, Some(&mut out2), 64).expect("lock ok");
        drop(com2);
        assert_eq!(out2.as_slice(), b"SIXTEEN_BYTES_OK");
        assert!(b2.data[..16].iter().all(|&x| x == 0));
        assert_eq!(&b2.data[16..], b"GUARD_8B");
        assert_eq!(b2.unlock_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn crt6_m1_synthetic_origin_name_enforces_exact_14_extension_allowlist() {
        for (input, expected) in [
            ("secret/clip.MP4", "stream.mp4"),
            ("movie.m4v", "stream.m4v"),
            ("clip.mov", "stream.mov"),
            ("clip.webm", "stream.webm"),
            ("clip.mkv", "stream.mkv"),
            ("clip.avi", "stream.avi"),
            ("clip.wmv", "stream.wmv"),
            ("track.mp3", "stream.mp3"),
            ("track.WAV", "stream.wav"),
            ("track.flac", "stream.flac"),
            ("track.m4a", "stream.m4a"),
            ("track.aac", "stream.aac"),
            ("track.ogg", "stream.ogg"),
            ("track.wma", "stream.wma"),
        ] {
            assert_eq!(synthetic_origin_name(input), expected);
        }
        for hostile in [
            "malicious.nsc",
            "caption.sami",
            "caption.smi",
            "tv.wtv",
            "playlist.asx",
            "weird.xyz",
            "no_extension",
        ] {
            assert_eq!(
                synthetic_origin_name(hostile),
                "stream.bin",
                "CRT6-M1: unlisted extension `{hostile}` must map strictly to stream.bin"
            );
        }
    }

    #[test]
    fn crt6_m3_aborted_flag_immediately_wipes_secure_media_source_on_read_or_seek() {
        let aborted = Arc::new(AtomicBool::new(false));
        let mut src = SecureMediaSource::from_input(
            SecureMediaInput::LockedMemory(LockedBytes::from_slice(b"TOP_SECRET_MEDIA_CANARY!")),
            Arc::clone(&aborted),
        );
        let mut head = [0u8; 4];
        assert_eq!(src.read_bytes(&mut head).expect("initial read"), 4);
        assert_eq!(&head, b"TOP_");

        // Trigger timeout/panic abort flag -> next read or seek must immediately wipe & fail.
        aborted.store(true, Ordering::Release);
        let mut tail = [0u8; 4];
        assert_eq!(src.read_bytes(&mut tail), Err(E_FAIL));
        assert!(src.wiped, "CRT6-M3: aborted read_bytes must wipe source");
        assert_eq!(src.seek_to(0), Err(E_FAIL));
        if let MediaSourceInner::LockedMemory { ref data, pos } = src.inner {
            assert_eq!(pos, 0);
            assert!(
                data.as_bytes().iter().all(|&b| b == 0),
                "CRT6-M3: LockedMemory payload must be zeroed on abort"
            );
        } else {
            panic!("expected LockedMemory variant");
        }
    }

    #[test]
    fn crt7_m4_stalled_mf_worker_wipe_and_close_returns_within_deadline_and_wipes_source_and_frame()
    {
        use std::sync::Condvar;

        let stall_gate = Arc::new((Mutex::new(false), Condvar::new()));
        let stall_bg = Arc::clone(&stall_gate);
        let aborted = Arc::new(AtomicBool::new(false));
        let frame_slot = Arc::new(Mutex::new(VideoFrameSlot::new()));
        {
            let mut slot = frame_slot.lock().expect("lock frame_slot");
            slot.store_rgb32(2, 2, 8, &[0xABu8; 16]);
            assert!(!slot.bgra.is_empty());
        }
        let source = Arc::new(Mutex::new(SecureMediaSource::from_input(
            SecureMediaInput::LockedMemory(LockedBytes::from_slice(
                b"CRT7_M4_STALLED_MEDIA_SECRET_CANARY",
            )),
            Arc::clone(&aborted),
        )));
        let atomics = Arc::new(SharedMediaAtomics::new(5000));
        atomics.playing.store(true, Ordering::Release);
        let (cmd_tx, _cmd_rx) = mpsc::channel();

        // Simulate a wedged OS Media Foundation codec thread that never reacts to `Shutdown`.
        let worker = thread::spawn(move || {
            let (lock, cv) = &*stall_bg;
            let mut released = lock.lock().expect("lock gate");
            while !*released {
                released = cv.wait(released).expect("wait gate");
            }
        });

        let mut session = MediaPlayerSession {
            info: MediaStreamInfo {
                display_name: String::from("stalled.mp4"),
                content_kind: ContentKind::Video,
                caps: MediaStreamCaps {
                    has_video: true,
                    has_audio: false,
                    virtual_locked: true,
                },
                source_kind: MediaSourceKind::LockedMemory,
                video_dims: (2, 2),
                audio_sample_rate: 0,
                audio_channels: 0,
                duration_ms: 5000,
            },
            frame_slot: Arc::clone(&frame_slot),
            atomics: Arc::clone(&atomics),
            aborted: Arc::clone(&aborted),
            source: Arc::clone(&source),
            cmd_tx: Some(cmd_tx),
            worker: Some(worker),
        };

        let started = Instant::now();
        session.wipe_and_close();
        let elapsed = started.elapsed();

        assert!(
            elapsed <= Duration::from_millis(1800),
            "CRT7-M4: wipe_and_close() must return within bounded deadline on stalled codec, took {elapsed:?}"
        );
        assert!(
            aborted.load(Ordering::Acquire),
            "CRT7-M4: aborted flag must be set"
        );
        assert!(
            !atomics.playing.load(Ordering::Acquire),
            "CRT7-M4: playing flag must be cleared"
        );
        assert!(
            frame_slot.lock().expect("lock slot").bgra.is_empty(),
            "CRT7-M4: VideoFrameSlot pixels must be wiped immediately"
        );
        {
            let src_guard = source.lock().expect("lock source");
            assert!(
                src_guard.wiped,
                "CRT7-M4: shared SecureMediaSource must be wiped immediately even while codec is wedged"
            );
            if let MediaSourceInner::LockedMemory { ref data, pos } = src_guard.inner {
                assert_eq!(pos, 0);
                assert!(data.as_bytes().iter().all(|&b| b == 0));
            } else {
                panic!("expected LockedMemory variant");
            }
        }

        // Unblock test thread cleanly before exit.
        {
            let (lock, cv) = &*stall_gate;
            let mut released = lock.lock().expect("unlock gate");
            *released = true;
            cv.notify_all();
        }
    }
}
