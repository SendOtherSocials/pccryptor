use std::cell::Cell;
use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use zeroize::{Zeroize, Zeroizing};

use crate::i18n_gui::{active_lang, viewer_ui};
use crate::image_viewer::{decode_single_bgra_frame, ImageViewerState};

const RO_INIT_MULTITHREADED: i32 = 1;
const ASYNC_TIMEOUT: Duration = Duration::from_secs(15);
const OPEN_TIMEOUT_JOIN_BUDGET: Duration = Duration::from_millis(250);
const WIPE_CLOSE_JOIN_TIMEOUT: Duration = Duration::from_millis(1_200);
const MAX_PDF_RENDER_DIM: u32 = 4_096;
const MIN_PDF_RENDER_DIM: u32 = 64;
const DEFAULT_PDF_TARGET_WIDTH: u32 = 1_200;
const MAX_PDF_RENDERED_STREAM_BYTES: u64 = 64 * 1024 * 1024;

/// Minimum PDF zoom percentage.
pub const MIN_PDF_ZOOM_PCT: u32 = 50;
/// Default PDF zoom percentage.
pub const DEFAULT_PDF_ZOOM_PCT: u32 = 100;
/// Maximum PDF zoom percentage.
pub const MAX_PDF_ZOOM_PCT: u32 = 300;

type HString = *mut c_void;
type HResult = i32;

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct WinRtSize {
    width: f32,
    height: f32,
}

const IID_IASYNC_INFO: Guid = Guid {
    data1: 0x0000_0036,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};
const IID_ICLOSABLE: Guid = Guid {
    data1: 0x30D5_A829,
    data2: 0x7FA4,
    data3: 0x4026,
    data4: [0x83, 0xBB, 0xD7, 0x5B, 0xAE, 0x4E, 0xA9, 0x9E],
};
const IID_IBUFFER: Guid = Guid {
    data1: 0x905A_0FE0,
    data2: 0xBC53,
    data3: 0x11DF,
    data4: [0x8C, 0x49, 0x00, 0x1E, 0x4F, 0xC6, 0x86, 0xDA],
};
const IID_IBUFFER_FACTORY: Guid = Guid {
    data1: 0x71AF_914D,
    data2: 0xC10F,
    data3: 0x484B,
    data4: [0xBC, 0x50, 0x14, 0xBC, 0x62, 0x3B, 0x3A, 0x27],
};
const IID_IBUFFER_BYTE_ACCESS: Guid = Guid {
    data1: 0x905A_0FEF,
    data2: 0xBC53,
    data3: 0x11DF,
    data4: [0x8C, 0x49, 0x00, 0x1E, 0x4F, 0xC6, 0x86, 0xDA],
};
const IID_IRANDOM_ACCESS_STREAM: Guid = Guid {
    data1: 0x905A_0FE1,
    data2: 0xBC53,
    data3: 0x11DF,
    data4: [0x8C, 0x49, 0x00, 0x1E, 0x4F, 0xC6, 0x86, 0xDA],
};
const IID_IINPUT_STREAM: Guid = Guid {
    data1: 0x905A_0FE2,
    data2: 0xBC53,
    data3: 0x11DF,
    data4: [0x8C, 0x49, 0x00, 0x1E, 0x4F, 0xC6, 0x86, 0xDA],
};
const IID_IOUTPUT_STREAM: Guid = Guid {
    data1: 0x905A_0FE6,
    data2: 0xBC53,
    data3: 0x11DF,
    data4: [0x8C, 0x49, 0x00, 0x1E, 0x4F, 0xC6, 0x86, 0xDA],
};
const IID_IPDF_DOCUMENT_STATICS: Guid = Guid {
    data1: 0x433A_0B5F,
    data2: 0xC007,
    data3: 0x4788,
    data4: [0x90, 0xF2, 0x08, 0x14, 0x3D, 0x92, 0x25, 0x99],
};
const IID_IPDF_PAGE_RENDER_OPTIONS: Guid = Guid {
    data1: 0x3C98_056F,
    data2: 0xB7CF,
    data3: 0x4C29,
    data4: [0x9A, 0x04, 0x52, 0xD9, 0x02, 0x67, 0xF4, 0x25],
};

type RoInitFn = unsafe extern "system" fn(i32) -> HResult;
type RoUninitFn = unsafe extern "system" fn();
type WinCreateStrFn = unsafe extern "system" fn(*const u16, u32, *mut HString) -> HResult;
type WinDeleteStrFn = unsafe extern "system" fn(HString) -> HResult;
type RoGetFactoryFn = unsafe extern "system" fn(HString, *const Guid, *mut *mut c_void) -> HResult;
type RoActivateFn = unsafe extern "system" fn(HString, *mut *mut c_void) -> HResult;

struct CombaseApi {
    module: HMODULE,
    ro_initialize: RoInitFn,
    ro_uninitialize: RoUninitFn,
    create_string: WinCreateStrFn,
    delete_string: WinDeleteStrFn,
    get_factory: RoGetFactoryFn,
    activate_instance: RoActivateFn,
    /// Set if a timed-out `WinRT` async op failed to reach terminal status after `Cancel()` (`CRT-21`),
    /// preventing unsafe `FreeLibrary(combase.dll)` underneath a live background OS callback.
    suppress_unload: std::cell::Cell<bool>,
}

impl CombaseApi {
    fn load() -> Result<Self, String> {
        let mut dll: Vec<u16> = "combase.dll".encode_utf16().collect();
        dll.push(0);
        // SAFETY: Dynamically loads standard Windows WinRT core DLL strictly from System32
        // (`LOAD_LIBRARY_SEARCH_SYSTEM32`) to prevent CWE-427 portable-dir DLL hijacking.
        let module =
            unsafe { LoadLibraryExW(dll.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        // KB-14I-01: Harden any `LdrpThreadPool` (`SKIP_THREAD_ATTACH`) workers spawned by `combase.dll`.
        let _ = pccryptor_core::sweep_process_threads_dacl();
        if module.is_null() {
            return Err(String::from(viewer_ui::pdf_err_no_combase(active_lang())));
        }

        let Some(p_init) = load_sym(module, b"RoInitialize\0") else {
            // SAFETY: Releases loaded module on partial failure.
            unsafe {
                let _ = FreeLibrary(module);
            }
            return Err(viewer_ui::pdf_err_missing_sym(
                "RoInitialize",
                active_lang(),
            ));
        };
        let Some(p_uninit) = load_sym(module, b"RoUninitialize\0") else {
            // SAFETY: Releases loaded module on partial failure.
            unsafe {
                let _ = FreeLibrary(module);
            }
            return Err(viewer_ui::pdf_err_missing_sym(
                "RoUninitialize",
                active_lang(),
            ));
        };
        let Some(sym_create_str) = load_sym(module, b"WindowsCreateString\0") else {
            // SAFETY: Releases loaded module on partial failure.
            unsafe {
                let _ = FreeLibrary(module);
            }
            return Err(viewer_ui::pdf_err_missing_sym(
                "WindowsCreateString",
                active_lang(),
            ));
        };
        let Some(sym_delete_str) = load_sym(module, b"WindowsDeleteString\0") else {
            // SAFETY: Releases loaded module on partial failure.
            unsafe {
                let _ = FreeLibrary(module);
            }
            return Err(viewer_ui::pdf_err_missing_sym(
                "WindowsDeleteString",
                active_lang(),
            ));
        };
        let Some(p_fac) = load_sym(module, b"RoGetActivationFactory\0") else {
            // SAFETY: Releases loaded module on partial failure.
            unsafe {
                let _ = FreeLibrary(module);
            }
            return Err(viewer_ui::pdf_err_missing_sym(
                "RoGetActivationFactory",
                active_lang(),
            ));
        };
        let Some(p_act) = load_sym(module, b"RoActivateInstance\0") else {
            // SAFETY: Releases loaded module on partial failure.
            unsafe {
                let _ = FreeLibrary(module);
            }
            return Err(viewer_ui::pdf_err_missing_sym(
                "RoActivateInstance",
                active_lang(),
            ));
        };

        // SAFETY: All symbols were resolved by exact WinRT ABI name from `combase.dll`.
        unsafe {
            Ok(Self {
                module,
                ro_initialize: core::mem::transmute::<*const c_void, RoInitFn>(p_init),
                ro_uninitialize: core::mem::transmute::<*const c_void, RoUninitFn>(p_uninit),
                create_string: core::mem::transmute::<*const c_void, WinCreateStrFn>(
                    sym_create_str,
                ),
                delete_string: core::mem::transmute::<*const c_void, WinDeleteStrFn>(
                    sym_delete_str,
                ),
                get_factory: core::mem::transmute::<*const c_void, RoGetFactoryFn>(p_fac),
                activate_instance: core::mem::transmute::<*const c_void, RoActivateFn>(p_act),
                suppress_unload: std::cell::Cell::new(false),
            })
        }
    }

    fn make_hstring(&self, s: &str) -> Result<HStringGuard<'_>, String> {
        let utf16: Vec<u16> = s.encode_utf16().collect();
        let len = u32::try_from(utf16.len())
            .map_err(|_| String::from(viewer_ui::pdf_err_hstring_overflow(active_lang())))?;
        let mut hs: HString = ptr::null_mut();
        // SAFETY: Valid UTF-16 slice and out pointer.
        let hr = unsafe { (self.create_string)(utf16.as_ptr(), len, ptr::from_mut(&mut hs)) };
        if hr < 0 {
            return Err(viewer_ui::pdf_err_hstring(hr, active_lang()));
        }
        Ok(HStringGuard { api: self, raw: hs })
    }
}

#[cfg(test)]
fn format_winrt_hstring_overflow_ru() -> String {
    String::from(viewer_ui::pdf_err_hstring_overflow(
        pccryptor_core::Lang::Ru,
    ))
}

#[cfg(test)]
fn format_winrt_hstring_error_ru(hr: HResult) -> String {
    viewer_ui::pdf_err_hstring(hr, pccryptor_core::Lang::Ru)
}

#[cfg(test)]
fn format_winrt_async_info_error_ru(hr: HResult) -> String {
    viewer_ui::pdf_err_async_info(hr, pccryptor_core::Lang::Ru)
}

#[cfg(test)]
fn format_winrt_pdf_op_error_ru(err_code: HResult) -> String {
    viewer_ui::pdf_err_op(err_code, pccryptor_core::Lang::Ru)
}

impl Drop for CombaseApi {
    fn drop(&mut self) {
        if !self.module.is_null() && !self.suppress_unload.get() {
            // SAFETY: Balances `LoadLibraryExW` once all WinRT calls have reached terminal state.
            unsafe {
                let _ = FreeLibrary(self.module);
            }
            self.module = ptr::null_mut();
        }
    }
}

fn load_sym(module: HMODULE, name_nul: &[u8]) -> Option<*const c_void> {
    // SAFETY: `name_nul` is NUL-terminated ASCII symbol name.
    let fp = unsafe { GetProcAddress(module, name_nul.as_ptr()) }?;
    Some(fp as *const c_void)
}

struct HStringGuard<'a> {
    api: &'a CombaseApi,
    raw: HString,
}

impl Drop for HStringGuard<'_> {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: Releases owned `HSTRING`.
            unsafe {
                let _ = (self.api.delete_string)(self.raw);
            }
            self.raw = ptr::null_mut();
        }
    }
}

struct ComPtr(*mut c_void);

impl ComPtr {
    const fn is_null(&self) -> bool {
        self.0.is_null()
    }

    fn query_interface(&self, iid: &Guid) -> Result<Self, HResult> {
        if self.0.is_null() {
            return Err(-2_147_467_261); // E_POINTER
        }
        let mut out: *mut c_void = ptr::null_mut();
        // SAFETY: Slot 0 of any COM vtable is `IUnknown::QueryInterface`.
        let hr = unsafe {
            let vtbl = *(self.0.cast::<*const *const c_void>());
            let qi: unsafe extern "system" fn(
                *mut c_void,
                *const Guid,
                *mut *mut c_void,
            ) -> HResult = core::mem::transmute(*vtbl);
            qi(self.0, ptr::from_ref(iid), ptr::from_mut(&mut out))
        };
        if hr < 0 || out.is_null() {
            Err(if hr < 0 { hr } else { -2_147_467_262 })
        } else {
            Ok(Self(out))
        }
    }

    /// # Safety
    /// Caller guarantees `self.0` points to a live COM object whose vtable has at least `index + 1` entries.
    unsafe fn vtable_slot(&self, index: usize) -> *const c_void {
        // SAFETY: Caller ensures `self.0` is a valid non-null COM object with at least `index + 1` slots.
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

/// Rendered PDF page payload kept strictly in `Zeroizing<Vec<u8>>` RAM (`0` bytes on disk).
pub struct RenderedPdfPage {
    pub page_index: u32,
    pub page_count: u32,
    pub width: u32,
    pub height: u32,
    pub bgra: Zeroizing<Vec<u8>>,
}

enum PdfCmd {
    Render {
        page_index: u32,
        target_width: u32,
        reply: Sender<Result<RenderedPdfPage, String>>,
    },
    Shutdown,
}

/// In-memory Windows 10/11 native `Windows.Data.Pdf` session running on a dedicated MTA thread
/// with zero temporary files, zero network DLLs, and deterministic RAM scrubbing on close.
pub struct WinRtPdfSession {
    page_count: u32,
    current_page: u32,
    zoom_pct: u32,
    aborted: Arc<AtomicBool>,
    owned_pdf: Arc<Mutex<Zeroizing<Vec<u8>>>>,
    tx: Option<Sender<PdfCmd>>,
    worker: Option<JoinHandle<()>>,
    /// Rendered active page image displayed via the scrubbed double-buffered DIB canvas.
    pub page_image: ImageViewerState,
}

fn wipe_shared_pdf_buf(owned_pdf: &Mutex<Zeroizing<Vec<u8>>>) {
    if let Ok(mut buf) = owned_pdf.try_lock() {
        buf.zeroize();
        buf.clear();
    }
}

fn bounded_join_pdf_worker(
    handle: JoinHandle<()>,
    owned_pdf: &Mutex<Zeroizing<Vec<u8>>>,
    budget: Duration,
) {
    let deadline = Instant::now() + budget;
    while !handle.is_finished() && Instant::now() < deadline {
        wipe_shared_pdf_buf(owned_pdf);
        thread::sleep(Duration::from_millis(10));
    }
    if handle.is_finished() {
        let _ = handle.join();
    } else {
        // CRT8-M1: Cleanly detach only after `page_image.wipe()`, `aborted = true`, and
        // `owned_pdf.try_lock().zeroize()` have already scrubbed RAM.
        drop(handle);
    }
}

impl WinRtPdfSession {
    /// Opens decrypted PDF bytes strictly in RAM via `Windows.Data.Pdf` (`InMemoryRandomAccessStream`)
    /// and renders page 1 immediately.
    ///
    /// # Errors
    /// Returns an honest Russian explanation if `Windows.Data.Pdf` is unavailable on this system,
    /// the PDF is password-protected/corrupted, or rendering times out.
    pub fn open_from_memory(pdf_bytes: &[u8]) -> Result<Self, String> {
        let owned_pdf = Arc::new(Mutex::new(Zeroizing::new(pdf_bytes.to_vec())));
        let aborted = Arc::new(AtomicBool::new(false));
        let owned_pdf_worker = Arc::clone(&owned_pdf);
        let aborted_worker = Arc::clone(&aborted);
        let (cmd_tx, cmd_rx) = mpsc::channel::<PdfCmd>();
        let (init_tx, init_rx) = mpsc::channel::<Result<u32, String>>();

        let worker = thread::Builder::new()
            .name(String::from("pccryptor-winrt-pdf"))
            .spawn(move || {
                let _ = pccryptor_core::harden_current_thread_dacl();
                run_pdf_mta_worker(&owned_pdf_worker, &aborted_worker, &init_tx, &cmd_rx);
                if let Ok(mut buf) = owned_pdf_worker.lock() {
                    buf.zeroize();
                    buf.clear();
                }
            })
            .map_err(|_| {
                aborted.store(true, Ordering::Release);
                wipe_shared_pdf_buf(&owned_pdf);
                String::from(viewer_ui::pdf_err_spawn_thread(active_lang()))
            })?;

        let page_count = match init_rx.recv_timeout(ASYNC_TIMEOUT) {
            Ok(Ok(count)) => count,
            Ok(Err(msg)) => {
                aborted.store(true, Ordering::Release);
                wipe_shared_pdf_buf(&owned_pdf);
                drop(cmd_tx);
                bounded_join_pdf_worker(worker, &owned_pdf, OPEN_TIMEOUT_JOIN_BUDGET);
                wipe_shared_pdf_buf(&owned_pdf);
                return Err(msg);
            }
            Err(_) => {
                // CRT8-M1: Signal immediate abort, scrub shared `owned_pdf`, and bound worker join
                // (`<= 250 ms`) so a wedged WinRT call can never hang the UI thread past timeout.
                aborted.store(true, Ordering::Release);
                wipe_shared_pdf_buf(&owned_pdf);
                let _ = cmd_tx.send(PdfCmd::Shutdown);
                drop(cmd_tx);
                bounded_join_pdf_worker(worker, &owned_pdf, OPEN_TIMEOUT_JOIN_BUDGET);
                wipe_shared_pdf_buf(&owned_pdf);
                return Err(String::from(viewer_ui::pdf_err_init_timeout(active_lang())));
            }
        };

        let mut session = Self {
            page_count,
            current_page: 0,
            zoom_pct: DEFAULT_PDF_ZOOM_PCT,
            aborted,
            owned_pdf,
            tx: Some(cmd_tx),
            worker: Some(worker),
            page_image: ImageViewerState::new(),
        };
        session.render_current_page()?;
        Ok(session)
    }

    #[cfg(test)]
    pub(crate) fn new_stalled_for_test(
        pdf_payload: &[u8],
        aborted: Arc<AtomicBool>,
        owned_pdf: Arc<Mutex<Zeroizing<Vec<u8>>>>,
        worker: JoinHandle<()>,
    ) -> Self {
        if let Ok(mut buf) = owned_pdf.lock() {
            buf.zeroize();
            buf.clear();
            buf.extend_from_slice(pdf_payload);
        }
        let (tx, _rx) = mpsc::channel();
        let mut page_image = ImageViewerState::new();
        page_image.load_single_bgra(2, 2, Zeroizing::new(vec![0xCDu8; 16]), "PDF (Stalled Test)");
        Self {
            page_count: 1,
            current_page: 0,
            zoom_pct: DEFAULT_PDF_ZOOM_PCT,
            aborted,
            owned_pdf,
            tx: Some(tx),
            worker: Some(worker),
            page_image,
        }
    }

    /// Returns total pages in the opened PDF.
    #[must_use]
    pub const fn page_count(&self) -> u32 {
        self.page_count
    }

    /// Returns 0-based active page index.
    #[must_use]
    pub const fn current_page(&self) -> u32 {
        self.current_page
    }

    /// Returns current PDF render zoom percentage (`50..=300`).
    #[must_use]
    pub const fn zoom_pct(&self) -> u32 {
        self.zoom_pct
    }

    /// Navigates to the next page, wiping the previous rendered page bitmap first.
    ///
    /// # Errors
    /// Returns a Russian error string if rendering fails.
    pub fn next_page(&mut self) -> Result<bool, String> {
        if self.current_page + 1 >= self.page_count {
            return Ok(false);
        }
        self.go_to_page(self.current_page + 1)?;
        Ok(true)
    }

    /// Navigates to the previous page, wiping the previous rendered page bitmap first.
    ///
    /// # Errors
    /// Returns a Russian error string if rendering fails.
    pub fn prev_page(&mut self) -> Result<bool, String> {
        if self.current_page == 0 {
            return Ok(false);
        }
        self.go_to_page(self.current_page - 1)?;
        Ok(true)
    }

    /// Jumps to a 0-based page index, scrubbing previous page pixels before rendering.
    ///
    /// # Errors
    /// Returns a Russian error string if rendering fails.
    pub fn go_to_page(&mut self, index: u32) -> Result<(), String> {
        let clamped = index.min(self.page_count.saturating_sub(1));
        self.current_page = clamped;
        self.render_current_page()
    }

    /// Increases PDF render zoom by 25% and re-renders crisply in RAM.
    ///
    /// # Errors
    /// Returns a Russian error string if rendering fails.
    pub fn zoom_in(&mut self) -> Result<(), String> {
        self.zoom_pct = self.zoom_pct.saturating_add(25).min(MAX_PDF_ZOOM_PCT);
        self.render_current_page()
    }

    /// Decreases PDF render zoom by 25% and re-renders in RAM.
    ///
    /// # Errors
    /// Returns a Russian error string if rendering fails.
    pub fn zoom_out(&mut self) -> Result<(), String> {
        self.zoom_pct = self.zoom_pct.saturating_sub(25).max(MIN_PDF_ZOOM_PCT);
        self.render_current_page()
    }

    /// Resets PDF zoom to 100% and re-renders.
    ///
    /// # Errors
    /// Returns a Russian error string if rendering fails.
    pub fn zoom_reset(&mut self) -> Result<(), String> {
        self.zoom_pct = DEFAULT_PDF_ZOOM_PCT;
        self.render_current_page()
    }

    /// Re-renders the active PDF page after immediately scrubbing the previous page's pixels.
    ///
    /// # Errors
    /// Returns a Russian error string if the `WinRT` worker fails or times out.
    pub fn render_current_page(&mut self) -> Result<(), String> {
        self.page_image.wipe();
        let Some(ref tx) = self.tx else {
            return Err(String::from(viewer_ui::pdf_err_session_closed(
                active_lang(),
            )));
        };
        let target_width = ((DEFAULT_PDF_TARGET_WIDTH * self.zoom_pct) / 100)
            .clamp(MIN_PDF_RENDER_DIM, MAX_PDF_RENDER_DIM);
        let (reply_tx, reply_rx) = mpsc::channel();
        tx.send(PdfCmd::Render {
            page_index: self.current_page,
            target_width,
            reply: reply_tx,
        })
        .map_err(|_| String::from(viewer_ui::pdf_err_worker_died(active_lang())))?;

        let rendered = reply_rx
            .recv_timeout(ASYNC_TIMEOUT)
            .map_err(|_| String::from(viewer_ui::pdf_err_render_timeout(active_lang())))??;
        self.page_image.load_single_bgra(
            rendered.width,
            rendered.height,
            rendered.bgra,
            "PDF (WinRT)",
        );
        Ok(())
    }

    /// Immediately wipes rendered page pixels, flags abort, zeroizes shared `owned_pdf`, zeroes
    /// the `WinRT` in-memory PDF stream, and waits strictly up to [`WIPE_CLOSE_JOIN_TIMEOUT`]
    /// (`CRT8-M1`).
    pub fn wipe_and_close(&mut self) {
        self.page_image.wipe();
        self.aborted.store(true, Ordering::Release);
        wipe_shared_pdf_buf(&self.owned_pdf);
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(PdfCmd::Shutdown);
        }
        if let Some(handle) = self.worker.take() {
            bounded_join_pdf_worker(handle, &self.owned_pdf, WIPE_CLOSE_JOIN_TIMEOUT);
        }
        wipe_shared_pdf_buf(&self.owned_pdf);
        self.page_image.wipe();
    }
}

impl Drop for WinRtPdfSession {
    fn drop(&mut self) {
        self.wipe_and_close();
    }
}

fn run_pdf_mta_worker(
    owned_pdf: &Mutex<Zeroizing<Vec<u8>>>,
    aborted: &AtomicBool,
    init_tx: &Sender<Result<u32, String>>,
    cmd_rx: &Receiver<PdfCmd>,
) {
    let api = match CombaseApi::load() {
        Ok(a) => a,
        Err(msg) => {
            wipe_shared_pdf_buf(owned_pdf);
            let _ = init_tx.send(Err(msg));
            return;
        }
    };

    // SAFETY: Initializes WinRT MTA on this dedicated helper thread.
    let hr_init = unsafe { (api.ro_initialize)(RO_INIT_MULTITHREADED) };
    // KB-14I-01: Harden any `LdrpThreadPool` (`SKIP_THREAD_ATTACH`) workers spawned by `RoInitialize`.
    let _ = pccryptor_core::sweep_process_threads_dacl();
    if hr_init < 0 && hr_init != 1 {
        wipe_shared_pdf_buf(owned_pdf);
        let _ = init_tx.send(Err(viewer_ui::pdf_err_ro_init_mta(hr_init, active_lang())));
        return;
    }

    let open_res = open_pdf_document_in_ram(&api, owned_pdf, aborted);
    if let Ok(mut buf) = owned_pdf.lock() {
        buf.zeroize();
        buf.clear();
    }

    let (pdf_doc, src_stream, src_len, page_count) = match open_res {
        Ok(tuple) => tuple,
        Err(msg) => {
            let _ = init_tx.send(Err(msg));
            if !api.suppress_unload.get() {
                // SAFETY: Balances `RoInitialize` only when no canceled WinRT async op is still live.
                unsafe {
                    (api.ro_uninitialize)();
                }
            }
            return;
        }
    };

    if aborted.load(Ordering::Acquire) || init_tx.send(Ok(page_count)).is_err() {
        // Release `PdfDocument` strictly BEFORE scrubbing & closing its backing stream (`EXT-FINAL-32`).
        drop(pdf_doc);
        if !api.suppress_unload.get() {
            scrub_and_close_stream(&api, &src_stream, src_len);
        }
        drop(src_stream);
        if !api.suppress_unload.get() {
            // SAFETY: Balances `RoInitialize`.
            unsafe {
                (api.ro_uninitialize)();
            }
        }
        return;
    }

    while !aborted.load(Ordering::Acquire) {
        let Ok(cmd) = cmd_rx.recv() else {
            break;
        };
        match cmd {
            PdfCmd::Render {
                page_index,
                target_width,
                reply,
            } => {
                if aborted.load(Ordering::Acquire) {
                    break;
                }
                let res = render_pdf_page_in_ram(
                    &api,
                    &pdf_doc,
                    page_index,
                    page_count,
                    target_width,
                    aborted,
                );
                let _ = pccryptor_core::sweep_process_threads_dacl_if_dll_loaded();
                let _ = reply.send(res);
                if api.suppress_unload.get() || aborted.load(Ordering::Acquire) {
                    break;
                }
            }
            PdfCmd::Shutdown => break,
        }
    }

    drop(pdf_doc);
    if !api.suppress_unload.get() {
        scrub_and_close_stream(&api, &src_stream, src_len);
    }
    drop(src_stream);
    if !api.suppress_unload.get() {
        // SAFETY: All COM interfaces reached terminal state before `RoUninitialize`.
        unsafe {
            (api.ro_uninitialize)();
        }
    }
}

struct ClosableGuard<'a> {
    api: &'a CombaseApi,
    obj: &'a ComPtr,
}

impl Drop for ClosableGuard<'_> {
    fn drop(&mut self) {
        // CRT2-M3: Never invoke `IClosable::Close()` on an object that may still be in use
        // by an undrained WinRT async operation.
        if !self.api.suppress_unload.get() {
            close_closable(self.obj);
        }
    }
}

struct StreamScrubGuard<'a> {
    api: &'a CombaseApi,
    stream: &'a ComPtr,
    byte_len: usize,
    active: bool,
}

impl<'a> StreamScrubGuard<'a> {
    const fn new(api: &'a CombaseApi, stream: &'a ComPtr, byte_len: usize) -> Self {
        Self {
            api,
            stream,
            byte_len,
            active: true,
        }
    }

    const fn set_byte_len(&mut self, byte_len: usize) {
        self.byte_len = byte_len;
    }

    const fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for StreamScrubGuard<'_> {
    fn drop(&mut self) {
        // CRT2-M3: Suppress stream overwrite/close if an undrained WinRT async operation is
        // still executing in the OS threadpool.
        if self.active && !self.api.suppress_unload.get() {
            let scrub_len = if self.byte_len > 0 {
                self.byte_len
            } else {
                usize::try_from(query_stream_size(self.stream).min(MAX_PDF_RENDERED_STREAM_BYTES))
                    .unwrap_or(0)
            };
            scrub_and_close_stream(self.api, self.stream, scrub_len);
        }
    }
}

struct RawBufferZeroGuard<'a> {
    suppress_unload: &'a Cell<bool>,
    ptr: *mut u8,
    len: usize,
}

impl Drop for RawBufferZeroGuard<'_> {
    fn drop(&mut self) {
        // CRT2-M3: Never zeroize an `IBuffer` backing pointer while an undrained WinRT
        // `WriteAsync`/`ReadAsync` operation may still hold live references to it.
        if !self.suppress_unload.get() && !self.ptr.is_null() && self.len > 0 {
            // SAFETY: `self.ptr` points to `self.len` writable bytes inside a live WinRT `IBuffer`
            // whose `ComPtr` outlives this guard in the same lexical scope, and
            // `!self.suppress_unload.get()` guarantees no undrained WinRT async op still uses it.
            unsafe {
                core::slice::from_raw_parts_mut(self.ptr, self.len).zeroize();
            }
        }
    }
}

fn query_stream_size(stream: &ComPtr) -> u64 {
    if stream.is_null() {
        return 0;
    }
    let mut size_u64 = 0u64;
    // SAFETY: `IRandomAccessStream` slot 6 is `get_Size(out u64*)`.
    let hr = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *mut u64) -> HResult =
            core::mem::transmute(stream.vtable_slot(6));
        f(stream.0, ptr::from_mut(&mut size_u64))
    };
    if hr < 0 {
        0
    } else {
        size_u64
    }
}

fn open_pdf_document_in_ram(
    api: &CombaseApi,
    owned_pdf: &Mutex<Zeroizing<Vec<u8>>>,
    aborted: &AtomicBool,
) -> Result<(ComPtr, ComPtr, usize, u32), String> {
    // CRT8-M1 / CRT9-L07: Copy `owned_pdf` into the WinRT `IBuffer` inside a tight lock scope and
    // immediately zeroize + clear + drop the lock strictly BEFORE `put_Length` / `WriteAsync` /
    // `wait_async_completed`, so `wipe_shared_pdf_buf()` (`try_lock()`) is never blocked on stall.
    let (stream, pdf_len) = create_memory_stream_from_locked_pdf(api, owned_pdf, aborted)?;
    let mut stream_guard = StreamScrubGuard::new(api, &stream, pdf_len);

    if aborted.load(Ordering::Acquire) {
        return Err(String::from(viewer_ui::pdf_err_open_cancelled(
            active_lang(),
        )));
    }

    let class_hs = api.make_hstring("Windows.Data.Pdf.PdfDocument")?;
    let mut factory_raw: *mut c_void = ptr::null_mut();
    // SAFETY: Requests `IPdfDocumentStatics` activation factory.
    let hr = unsafe {
        (api.get_factory)(
            class_hs.raw,
            ptr::from_ref(&IID_IPDF_DOCUMENT_STATICS),
            ptr::from_mut(&mut factory_raw),
        )
    };
    // KB-14I-01: Harden any `LdrpThreadPool` (`SKIP_THREAD_ATTACH`) workers spawned by `Windows.Data.Pdf.dll`.
    let _ = pccryptor_core::sweep_process_threads_dacl();
    if hr < 0 || factory_raw.is_null() {
        return Err(String::from(viewer_ui::pdf_err_winrt_unavailable(
            active_lang(),
        )));
    }
    let statics = ComPtr(factory_raw);

    let mut async_op_raw: *mut c_void = ptr::null_mut();
    // SAFETY: `IPdfDocumentStatics` slot 8 is `LoadFromStreamAsync(IRandomAccessStream*, out IAsyncOperation<PdfDocument>*)`.
    let hr_load = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> HResult =
            core::mem::transmute(statics.vtable_slot(8));
        f(statics.0, stream.0, ptr::from_mut(&mut async_op_raw))
    };
    if hr_load < 0 || async_op_raw.is_null() {
        return Err(String::from(viewer_ui::pdf_err_load_start(active_lang())));
    }
    let async_op = ComPtr(async_op_raw);
    let load_wait = wait_async_completed(api, &async_op, Some(aborted));
    let _ = pccryptor_core::sweep_process_threads_dacl();
    if let Err(msg) = load_wait {
        if api.suppress_unload.get() {
            stream_guard.disarm();
        }
        return Err(viewer_ui::pdf_err_open_failed(&msg, active_lang()));
    }

    let mut doc_raw: *mut c_void = ptr::null_mut();
    // SAFETY: `IAsyncOperation<PdfDocument>` slot 8 is `GetResults(out IPdfDocument*)`.
    let hr_res = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult =
            core::mem::transmute(async_op.vtable_slot(8));
        f(async_op.0, ptr::from_mut(&mut doc_raw))
    };
    if hr_res < 0 || doc_raw.is_null() {
        return Err(String::from(viewer_ui::pdf_err_rejected(active_lang())));
    }
    let pdf_doc = ComPtr(doc_raw);

    let mut page_count = 0u32;
    // SAFETY: `IPdfDocument` slot 7 is `get_PageCount(out u32*)`.
    let hr_cnt = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *mut u32) -> HResult =
            core::mem::transmute(pdf_doc.vtable_slot(7));
        f(pdf_doc.0, ptr::from_mut(&mut page_count))
    };
    if hr_cnt < 0 || page_count == 0 {
        return Err(String::from(viewer_ui::pdf_err_no_pages(active_lang())));
    }

    stream_guard.disarm();
    drop(stream_guard);
    Ok((pdf_doc, stream, pdf_len, page_count))
}

fn render_pdf_page_in_ram(
    api: &CombaseApi,
    pdf_doc: &ComPtr,
    page_index: u32,
    page_count: u32,
    target_width: u32,
    aborted: &AtomicBool,
) -> Result<RenderedPdfPage, String> {
    let mut page_raw: *mut c_void = ptr::null_mut();
    // SAFETY: `IPdfDocument` slot 6 is `GetPage(u32, out IPdfPage*)`.
    let hr_page = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HResult =
            core::mem::transmute(pdf_doc.vtable_slot(6));
        f(pdf_doc.0, page_index, ptr::from_mut(&mut page_raw))
    };
    if hr_page < 0 || page_raw.is_null() {
        return Err(viewer_ui::pdf_err_get_page(page_index + 1, active_lang()));
    }
    let page = ComPtr(page_raw);
    let _page_close = ClosableGuard { api, obj: &page };

    let mut size = WinRtSize::default();
    // SAFETY: `IPdfPage` slot 10 is `get_Size(out WinRtSize*)`.
    let hr_sz = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *mut WinRtSize) -> HResult =
            core::mem::transmute(page.vtable_slot(10));
        f(page.0, ptr::from_mut(&mut size))
    };
    let (dst_w, dst_h) = compute_pdf_pixel_dims(hr_sz, size, target_width);

    let out_stream = activate_in_memory_stream(api)?;
    let mut out_stream_guard = StreamScrubGuard::new(api, &out_stream, 0);
    let options = create_pdf_render_options(api, dst_w, dst_h)?;

    let mut action_raw: *mut c_void = ptr::null_mut();
    // SAFETY: `IPdfPage` slot 7 is `RenderWithOptionsToStreamAsync(IRandomAccessStream*, IPdfPageRenderOptions*, out IAsyncAction*)`.
    let hr_rnd = unsafe {
        let f: unsafe extern "system" fn(
            *mut c_void,
            *mut c_void,
            *mut c_void,
            *mut *mut c_void,
        ) -> HResult = core::mem::transmute(page.vtable_slot(7));
        f(
            page.0,
            out_stream.0,
            options.0,
            ptr::from_mut(&mut action_raw),
        )
    };
    if hr_rnd < 0 || action_raw.is_null() {
        return Err(String::from(viewer_ui::pdf_err_render_start(active_lang())));
    }
    let action = ComPtr(action_raw);
    if let Err(msg) = wait_async_completed(api, &action, Some(aborted)) {
        if api.suppress_unload.get() {
            out_stream_guard.disarm();
        }
        return Err(msg);
    }

    // SAFETY: `IAsyncAction` slot 8 is `GetResults()`.
    let hr_done = unsafe {
        let f: unsafe extern "system" fn(*mut c_void) -> HResult =
            core::mem::transmute(action.vtable_slot(8));
        f(action.0)
    };
    if hr_done < 0 {
        return Err(String::from(
            viewer_ui::pdf_err_render_finish(active_lang()),
        ));
    }

    let mut encoded_img = read_all_stream_bytes(api, &out_stream, aborted)?;
    out_stream_guard.set_byte_len(encoded_img.len());
    drop(out_stream_guard);

    let decoded = decode_single_bgra_frame(&encoded_img);
    encoded_img.zeroize();
    let (width, height, bgra) = decoded?;

    Ok(RenderedPdfPage {
        page_index,
        page_count,
        width,
        height,
        bgra,
    })
}

fn compute_pdf_pixel_dims(hr_sz: HResult, size: WinRtSize, target_width: u32) -> (u32, u32) {
    let w = target_width.clamp(MIN_PDF_RENDER_DIM, MAX_PDF_RENDER_DIM);
    if hr_sz >= 0 && size.width > 1.0 && size.height > 1.0 {
        let ratio = f64::from(size.height) / f64::from(size.width);
        let raw_h = (f64::from(w) * ratio).round();
        let h = f64_to_u32_clamped(raw_h, MIN_PDF_RENDER_DIM, MAX_PDF_RENDER_DIM);
        (w, h)
    } else {
        (
            w,
            ((w * 141) / 100).clamp(MIN_PDF_RENDER_DIM, MAX_PDF_RENDER_DIM),
        )
    }
}

fn f64_to_u32_clamped(val: f64, lo: u32, hi: u32) -> u32 {
    if !val.is_finite() || val <= f64::from(lo) {
        return lo;
    }
    if val >= f64::from(hi) {
        return hi;
    }
    let mut out = lo;
    let mut step = hi.saturating_sub(lo);
    while step > 0 {
        let cand = out.saturating_add(step);
        if cand <= hi && f64::from(cand) <= val {
            out = cand;
        }
        step /= 2;
    }
    out
}

fn create_pdf_render_options(api: &CombaseApi, width: u32, height: u32) -> Result<ComPtr, String> {
    let cls = api.make_hstring("Windows.Data.Pdf.PdfPageRenderOptions")?;
    let mut insp_raw: *mut c_void = ptr::null_mut();
    // SAFETY: Activates `PdfPageRenderOptions` instance.
    let hr = unsafe { (api.activate_instance)(cls.raw, ptr::from_mut(&mut insp_raw)) };
    if hr < 0 || insp_raw.is_null() {
        return Err(String::from(viewer_ui::pdf_err_render_options(
            active_lang(),
        )));
    }
    let insp = ComPtr(insp_raw);
    let opts = insp
        .query_interface(&IID_IPDF_PAGE_RENDER_OPTIONS)
        .map_err(|_| viewer_ui::pdf_err_get_iface("IPdfPageRenderOptions", active_lang()))?;

    // SAFETY: `IPdfPageRenderOptions` slot 9=`put_DestinationWidth`, 11=`put_DestinationHeight`, 13=`put_BackgroundColor`.
    unsafe {
        let put_w: unsafe extern "system" fn(*mut c_void, u32) -> HResult =
            core::mem::transmute(opts.vtable_slot(9));
        let put_h: unsafe extern "system" fn(*mut c_void, u32) -> HResult =
            core::mem::transmute(opts.vtable_slot(11));
        let put_bg: unsafe extern "system" fn(*mut c_void, u32) -> HResult =
            core::mem::transmute(opts.vtable_slot(13));
        let _ = put_w(opts.0, width);
        let _ = put_h(opts.0, height);
        let _ = put_bg(opts.0, 0xFFFF_FFFF); // ARGB/RGBA white (A=255, R=255, G=255, B=255)
    }
    Ok(opts)
}

fn activate_in_memory_stream(api: &CombaseApi) -> Result<ComPtr, String> {
    let cls = api.make_hstring("Windows.Storage.Streams.InMemoryRandomAccessStream")?;
    let mut insp_raw: *mut c_void = ptr::null_mut();
    // SAFETY: Activates `InMemoryRandomAccessStream`.
    let hr = unsafe { (api.activate_instance)(cls.raw, ptr::from_mut(&mut insp_raw)) };
    if hr < 0 || insp_raw.is_null() {
        return Err(String::from(
            viewer_ui::pdf_err_create_stream(active_lang()),
        ));
    }
    let insp = ComPtr(insp_raw);
    insp.query_interface(&IID_IRANDOM_ACCESS_STREAM)
        .map_err(|_| viewer_ui::pdf_err_get_iface("IRandomAccessStream", active_lang()))
}

fn create_winrt_buffer(api: &CombaseApi, capacity: u32) -> Result<ComPtr, String> {
    let cls = api.make_hstring("Windows.Storage.Streams.Buffer")?;
    let mut factory_raw: *mut c_void = ptr::null_mut();
    // SAFETY: Gets `IBufferFactory` activation factory.
    let hr = unsafe {
        (api.get_factory)(
            cls.raw,
            ptr::from_ref(&IID_IBUFFER_FACTORY),
            ptr::from_mut(&mut factory_raw),
        )
    };
    if hr < 0 || factory_raw.is_null() {
        return Err(String::from(viewer_ui::pdf_err_get_buffer_factory(
            active_lang(),
        )));
    }
    let factory = ComPtr(factory_raw);

    let mut buf_raw: *mut c_void = ptr::null_mut();
    // SAFETY: `IBufferFactory` slot 6 is `Create(u32 capacity, out IBuffer*)`.
    let hr_create = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HResult =
            core::mem::transmute(factory.vtable_slot(6));
        f(factory.0, capacity, ptr::from_mut(&mut buf_raw))
    };
    if hr_create < 0 || buf_raw.is_null() {
        return Err(String::from(viewer_ui::pdf_err_alloc_buffer(active_lang())));
    }
    let raw_com = ComPtr(buf_raw);
    raw_com
        .query_interface(&IID_IBUFFER)
        .map_err(|_| viewer_ui::pdf_err_get_iface("IBuffer", active_lang()))
}

/// Copies `owned_pdf` into the pre-allocated `WinRT` `IBuffer` byte pointer inside a tight lock
/// scope, then immediately zeroizes, clears, and releases the `Mutex` guard strictly BEFORE any
/// `put_Length` / `WriteAsync` / `wait_async_completed` COM call (`CRT9-L07`).
///
/// # Safety
/// `dst_ptr` must be valid for writing `expected_len` bytes and must not overlap `owned_pdf`.
unsafe fn stage_locked_pdf_into_raw_buf(
    owned_pdf: &Mutex<Zeroizing<Vec<u8>>>,
    aborted: &AtomicBool,
    dst_ptr: *mut u8,
    expected_len: usize,
) -> Result<(), String> {
    let mut guard = owned_pdf
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if aborted.load(Ordering::Acquire) || guard.len() != expected_len {
        guard.zeroize();
        guard.clear();
        drop(guard);
        return Err(String::from(viewer_ui::pdf_err_open_cancelled(
            active_lang(),
        )));
    }
    if expected_len > 0 {
        // SAFETY: Caller guarantees `dst_ptr` points to a disjoint writable WinRT `IBuffer`
        // region of at least `expected_len` bytes.
        unsafe {
            ptr::copy_nonoverlapping(guard.as_ptr(), dst_ptr, expected_len);
        }
    }
    guard.zeroize();
    guard.clear();
    drop(guard);
    Ok(())
}

fn create_memory_stream_from_locked_pdf(
    api: &CombaseApi,
    owned_pdf: &Mutex<Zeroizing<Vec<u8>>>,
    aborted: &AtomicBool,
) -> Result<(ComPtr, usize), String> {
    let pdf_len = {
        let mut guard = owned_pdf
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if aborted.load(Ordering::Acquire) {
            guard.zeroize();
            guard.clear();
            return Err(String::from(viewer_ui::pdf_err_open_cancelled(
                active_lang(),
            )));
        }
        guard.len()
    };
    let len_u32 = u32::try_from(pdf_len)
        .map_err(|_| String::from(viewer_ui::pdf_err_too_large_buffer(active_lang())))?;

    let stream = match activate_in_memory_stream(api) {
        Ok(s) => s,
        Err(err) => {
            wipe_shared_pdf_buf(owned_pdf);
            return Err(err);
        }
    };
    // Attach `StreamScrubGuard` immediately so ANY error scrubs & closes the WinRT stream.
    let mut stream_guard = StreamScrubGuard::new(api, &stream, pdf_len);
    let buf = match create_winrt_buffer(api, len_u32.max(1)) {
        Ok(b) => b,
        Err(err) => {
            wipe_shared_pdf_buf(owned_pdf);
            return Err(err);
        }
    };
    let Ok(byte_access) = buf.query_interface(&IID_IBUFFER_BYTE_ACCESS) else {
        wipe_shared_pdf_buf(owned_pdf);
        return Err(viewer_ui::pdf_err_get_iface(
            "IBufferByteAccess",
            active_lang(),
        ));
    };
    let mut raw_ptr: *mut u8 = ptr::null_mut();
    // SAFETY: `IBufferByteAccess` inherits from `IUnknown`, so slot 3 is `Buffer(out *mut u8)`.
    let hr_ptr = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *mut *mut u8) -> HResult =
            core::mem::transmute(byte_access.vtable_slot(3));
        f(byte_access.0, ptr::from_mut(&mut raw_ptr))
    };
    if hr_ptr < 0 || raw_ptr.is_null() {
        wipe_shared_pdf_buf(owned_pdf);
        return Err(String::from(
            viewer_ui::pdf_err_buffer_access(active_lang()),
        ));
    }
    // Always scrub the temporary WinRT IBuffer staging memory on ALL exit paths unless an
    // undrained WinRT timeout suppressed buffer mutation (`CRT2-M3`).
    let _buf_zero_guard = RawBufferZeroGuard {
        suppress_unload: &api.suppress_unload,
        ptr: raw_ptr,
        len: pdf_len,
    };
    // SAFETY: `buf` was allocated with capacity >= `pdf_len` (`len_u32.max(1)`), so `raw_ptr` is
    // valid for writing `pdf_len` bytes and disjoint from `owned_pdf`.
    unsafe {
        stage_locked_pdf_into_raw_buf(owned_pdf, aborted, raw_ptr, pdf_len)?;
    }
    // Lock on `owned_pdf` is now released & its bytes are already zeroized/empty before ANY
    // `put_Length` / `WriteAsync` / `wait_async_completed` COM call (`CRT9-L07`).
    commit_winrt_buffer_to_stream(api, &stream, &buf, len_u32, Some(aborted))?;
    seek_stream(&stream, 0)?;
    stream_guard.disarm();
    drop(stream_guard);
    Ok((stream, pdf_len))
}

fn commit_winrt_buffer_to_stream(
    api: &CombaseApi,
    stream: &ComPtr,
    buf: &ComPtr,
    len_u32: u32,
    aborted: Option<&AtomicBool>,
) -> Result<(), String> {
    // SAFETY: `IBuffer` slot 8 is `put_Length(u32)`.
    let hr_len = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, u32) -> HResult =
            core::mem::transmute(buf.vtable_slot(8));
        f(buf.0, len_u32)
    };
    if hr_len < 0 {
        return Err(String::from(viewer_ui::pdf_err_buffer_len(active_lang())));
    }

    let out_stream = stream
        .query_interface(&IID_IOUTPUT_STREAM)
        .map_err(|_| viewer_ui::pdf_err_get_iface("IOutputStream", active_lang()))?;
    let mut op_raw: *mut c_void = ptr::null_mut();
    // SAFETY: `IOutputStream` slot 6 is `WriteAsync(IBuffer*, out IAsyncOperationWithProgress<u32,u32>*)`.
    let hr_w = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> HResult =
            core::mem::transmute(out_stream.vtable_slot(6));
        f(out_stream.0, buf.0, ptr::from_mut(&mut op_raw))
    };
    if hr_w < 0 || op_raw.is_null() {
        return Err(String::from(viewer_ui::pdf_err_write_stream(active_lang())));
    }
    let op = ComPtr(op_raw);
    wait_async_completed(api, &op, aborted)?;
    let mut written = 0u32;
    // SAFETY: `IAsyncOperationWithProgress` slot 10 is `GetResults(out u32*)`.
    let _ = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *mut u32) -> HResult =
            core::mem::transmute(op.vtable_slot(10));
        f(op.0, ptr::from_mut(&mut written))
    };
    Ok(())
}

fn write_bytes_to_stream(
    api: &CombaseApi,
    stream: &ComPtr,
    data: &[u8],
    aborted: Option<&AtomicBool>,
) -> Result<(), String> {
    let len_u32 = u32::try_from(data.len())
        .map_err(|_| String::from(viewer_ui::pdf_err_too_large_buffer(active_lang())))?;
    let buf = create_winrt_buffer(api, len_u32.max(1))?;
    let byte_access = buf
        .query_interface(&IID_IBUFFER_BYTE_ACCESS)
        .map_err(|_| viewer_ui::pdf_err_get_iface("IBufferByteAccess", active_lang()))?;

    let mut raw_ptr: *mut u8 = ptr::null_mut();
    // SAFETY: `IBufferByteAccess` inherits from `IUnknown`, so slot 3 is `Buffer(out *mut u8)`.
    let hr_ptr = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *mut *mut u8) -> HResult =
            core::mem::transmute(byte_access.vtable_slot(3));
        f(byte_access.0, ptr::from_mut(&mut raw_ptr))
    };
    if hr_ptr < 0 || raw_ptr.is_null() {
        return Err(String::from(
            viewer_ui::pdf_err_buffer_access(active_lang()),
        ));
    }
    if !data.is_empty() {
        // SAFETY: `buf` was created with capacity >= `data.len()`.
        unsafe {
            ptr::copy_nonoverlapping(data.as_ptr(), raw_ptr, data.len());
        }
    }
    // Always scrub the temporary WinRT IBuffer staging memory on ALL exit paths unless an
    // undrained WinRT timeout suppressed buffer mutation (`CRT2-M3`).
    let _buf_zero_guard = RawBufferZeroGuard {
        suppress_unload: &api.suppress_unload,
        ptr: raw_ptr,
        len: data.len(),
    };
    commit_winrt_buffer_to_stream(api, stream, &buf, len_u32, aborted)
}

fn read_all_stream_bytes(
    api: &CombaseApi,
    stream: &ComPtr,
    aborted: &AtomicBool,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut size_u64 = 0u64;
    // SAFETY: `IRandomAccessStream` slot 6 is `get_Size(out u64*)`.
    let hr_sz = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *mut u64) -> HResult =
            core::mem::transmute(stream.vtable_slot(6));
        f(stream.0, ptr::from_mut(&mut size_u64))
    };
    if hr_sz < 0 || size_u64 == 0 {
        return Err(String::from(viewer_ui::pdf_err_empty_image_stream(
            active_lang(),
        )));
    }
    if size_u64 > MAX_PDF_RENDERED_STREAM_BYTES {
        return Err(String::from(viewer_ui::pdf_err_page_exceeds_64mb(
            active_lang(),
        )));
    }
    let size_u32 = u32::try_from(size_u64)
        .map_err(|_| String::from(viewer_ui::pdf_err_page_exceeds_limit(active_lang())))?;
    let size_usize = usize::try_from(size_u32)
        .map_err(|_| String::from(viewer_ui::pdf_err_page_exceeds_limit(active_lang())))?;

    seek_stream(stream, 0)?;
    let in_stream = stream
        .query_interface(&IID_IINPUT_STREAM)
        .map_err(|_| viewer_ui::pdf_err_get_iface("IInputStream", active_lang()))?;
    let buf = create_winrt_buffer(api, size_u32)?;
    let orig_byte_access = buf.query_interface(&IID_IBUFFER_BYTE_ACCESS).ok();
    let orig_raw_ptr = orig_byte_access
        .as_ref()
        .map_or(ptr::null_mut(), query_ibuffer_raw_ptr);
    let _orig_buf_zero_guard = RawBufferZeroGuard {
        suppress_unload: &api.suppress_unload,
        ptr: orig_raw_ptr,
        len: size_usize,
    };

    let mut op_raw: *mut c_void = ptr::null_mut();
    // SAFETY: `IInputStream` slot 6 is `ReadAsync(IBuffer*, u32 count, u32 options, out IAsyncOperationWithProgress*)`.
    let hr_r = unsafe {
        let f: unsafe extern "system" fn(
            *mut c_void,
            *mut c_void,
            u32,
            u32,
            *mut *mut c_void,
        ) -> HResult = core::mem::transmute(in_stream.vtable_slot(6));
        f(in_stream.0, buf.0, size_u32, 0, ptr::from_mut(&mut op_raw))
    };
    if hr_r < 0 || op_raw.is_null() {
        return Err(String::from(
            viewer_ui::pdf_err_read_rendered(active_lang()),
        ));
    }
    let op = ComPtr(op_raw);
    wait_async_completed(api, &op, Some(aborted))?;

    let mut res_buf_raw: *mut c_void = ptr::null_mut();
    // SAFETY: `IAsyncOperationWithProgress` slot 10 is `GetResults(out IBuffer*)`.
    let hr_get = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult =
            core::mem::transmute(op.vtable_slot(10));
        f(op.0, ptr::from_mut(&mut res_buf_raw))
    };
    let read_buf_opt = if hr_get >= 0 && !res_buf_raw.is_null() {
        Some(ComPtr(res_buf_raw))
    } else {
        None
    };
    let read_buf_ref = read_buf_opt.as_ref().unwrap_or(&buf);

    let mut actual_len = 0u32;
    // SAFETY: `IBuffer` slot 7 is `get_Length(out u32*)`.
    let _ = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *mut u32) -> HResult =
            core::mem::transmute(read_buf_ref.vtable_slot(7));
        f(read_buf_ref.0, ptr::from_mut(&mut actual_len))
    };
    let copy_len = usize::try_from(actual_len).unwrap_or(0).min(size_usize);
    if copy_len == 0 {
        return Err(String::from(viewer_ui::pdf_err_zero_len(active_lang())));
    }

    let byte_access = read_buf_ref
        .query_interface(&IID_IBUFFER_BYTE_ACCESS)
        .map_err(|_| viewer_ui::pdf_err_get_iface("IBufferByteAccess", active_lang()))?;
    let raw_ptr = query_ibuffer_raw_ptr(&byte_access);
    if raw_ptr.is_null() {
        return Err(String::from(viewer_ui::pdf_err_read_pixels(active_lang())));
    }
    let _res_buf_zero_guard = RawBufferZeroGuard {
        suppress_unload: &api.suppress_unload,
        ptr: raw_ptr,
        len: copy_len,
    };

    let mut out = Zeroizing::new(vec![0u8; copy_len]);
    // SAFETY: `raw_ptr` holds `copy_len` valid bytes; scrubbed by `_res_buf_zero_guard` on exit.
    unsafe {
        ptr::copy_nonoverlapping(raw_ptr, out.as_mut_ptr(), copy_len);
    }
    Ok(out)
}

fn query_ibuffer_raw_ptr(byte_access: &ComPtr) -> *mut u8 {
    let mut raw_ptr: *mut u8 = ptr::null_mut();
    // SAFETY: `IBufferByteAccess` inherits from `IUnknown`, so slot 3 is `Buffer(out *mut u8)`.
    let hr = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *mut *mut u8) -> HResult =
            core::mem::transmute(byte_access.vtable_slot(3));
        f(byte_access.0, ptr::from_mut(&mut raw_ptr))
    };
    if hr < 0 {
        ptr::null_mut()
    } else {
        raw_ptr
    }
}

fn seek_stream(stream: &ComPtr, pos: u64) -> Result<(), String> {
    // SAFETY: `IRandomAccessStream` slot 11 is `Seek(u64)`.
    let hr = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, u64) -> HResult =
            core::mem::transmute(stream.vtable_slot(11));
        f(stream.0, pos)
    };
    if hr < 0 {
        Err(String::from(viewer_ui::pdf_err_seek_stream(active_lang())))
    } else {
        Ok(())
    }
}

fn scrub_and_close_stream(api: &CombaseApi, stream: &ComPtr, byte_len: usize) {
    const SCRUB_CHUNK_BYTES: usize = 64 * 1024;
    if api.suppress_unload.get() {
        return;
    }
    if !stream.is_null() && byte_len > 0 && seek_stream(stream, 0).is_ok() {
        // Overwrite in bounded 64 KiB heap chunks to avoid an OOM peak allocation or large stack array (`EXT-FINAL-32`).
        let zero_chunk = vec![0u8; SCRUB_CHUNK_BYTES];
        let mut remaining = byte_len;
        while remaining > 0 {
            let chunk_len = remaining.min(SCRUB_CHUNK_BYTES);
            let Some(slice) = zero_chunk.get(..chunk_len) else {
                break;
            };
            if write_bytes_to_stream(api, stream, slice, None).is_err() {
                if api.suppress_unload.get() {
                    return;
                }
                break;
            }
            remaining -= chunk_len;
        }
    }
    if api.suppress_unload.get() {
        return;
    }
    if !stream.is_null() {
        // SAFETY: `IRandomAccessStream` slot 7 is `put_Size(0)` to release backing stream buffer.
        unsafe {
            let put_sz: unsafe extern "system" fn(*mut c_void, u64) -> HResult =
                core::mem::transmute(stream.vtable_slot(7));
            let _ = put_sz(stream.0, 0);
        }
    }
    close_closable(stream);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AsyncDrainPoll {
    Drained,
    StillRunning,
    FailedClosed,
}

/// Fail-closed classifier for `IAsyncInfo::get_Status` polling during `WinRT` cancel drain (`CRT2-M3`).
///
/// Any negative HRESULT (`hr < 0`) is treated fail-closed (`FailedClosed`) so we never falsely
/// assume an operation reached terminal state and scrub live `WinRT` objects underneath it.
const fn classify_async_drain_poll(hr: HResult, status: i32) -> AsyncDrainPoll {
    if hr < 0 {
        AsyncDrainPoll::FailedClosed
    } else if matches!(status, 1..=3) {
        AsyncDrainPoll::Drained
    } else {
        AsyncDrainPoll::StillRunning
    }
}

fn close_closable(obj: &ComPtr) {
    if let Ok(closable) = obj.query_interface(&IID_ICLOSABLE) {
        // SAFETY: `IClosable` slot 6 is `Close()`.
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void) -> HResult =
                core::mem::transmute(closable.vtable_slot(6));
            let _ = f(closable.0);
        }
    }
}

fn wait_async_completed(
    api: &CombaseApi,
    async_obj: &ComPtr,
    aborted: Option<&AtomicBool>,
) -> Result<(), String> {
    const CANCEL_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
    let info = async_obj
        .query_interface(&IID_IASYNC_INFO)
        .map_err(|_| viewer_ui::pdf_err_get_iface("WinRT IAsyncInfo", active_lang()))?;

    let start = Instant::now();
    loop {
        let mut status = 0i32;
        // SAFETY: `IAsyncInfo` slot 7 is `get_Status(out i32*)`.
        let hr = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut i32) -> HResult =
                core::mem::transmute(info.vtable_slot(7));
            f(info.0, ptr::from_mut(&mut status))
        };
        if hr < 0 {
            // CRT2-M3: Cannot confirm terminal WinRT async state on failed `get_Status`; fail
            // closed by suppressing stream/buffer scrub and COM unload.
            api.suppress_unload.set(true);
            return Err(viewer_ui::pdf_err_async_info(hr, active_lang()));
        }
        match status {
            1 => return Ok(()), // AsyncStatus::Completed
            2 => {
                return Err(String::from(viewer_ui::pdf_err_winrt_cancelled(
                    active_lang(),
                )))
            }
            3 => {
                let mut err_code = 0i32;
                // SAFETY: `IAsyncInfo` slot 8 is `get_ErrorCode(out i32*)`.
                unsafe {
                    let f: unsafe extern "system" fn(*mut c_void, *mut i32) -> HResult =
                        core::mem::transmute(info.vtable_slot(8));
                    let _ = f(info.0, ptr::from_mut(&mut err_code));
                }
                return Err(viewer_ui::pdf_err_op(err_code, active_lang()));
            }
            _ => {
                let is_aborted = aborted.is_some_and(|flag| flag.load(Ordering::Acquire));
                if is_aborted || start.elapsed() >= ASYNC_TIMEOUT {
                    // SAFETY: `IAsyncInfo` slot 9 is `Cancel()`.
                    unsafe {
                        let cancel: unsafe extern "system" fn(*mut c_void) -> HResult =
                            core::mem::transmute(info.vtable_slot(9));
                        let _ = cancel(info.0);
                    }
                    // CRT-21: Drain `get_Status()` until WinRT transitions out of `Started (0)`
                    // into a terminal state (`Completed=1`, `Canceled=2`, `Error=3`) BEFORE caller
                    // scrubs backing streams or tears down WinRT/combase.dll.
                    let drain_start = Instant::now();
                    let drain_budget = if is_aborted {
                        Duration::from_millis(500)
                    } else {
                        CANCEL_DRAIN_TIMEOUT
                    };
                    let mut drained = false;
                    while drain_start.elapsed() < drain_budget {
                        let mut drain_status = 0i32;
                        // SAFETY: `IAsyncInfo` slot 7 is `get_Status(out i32*)`.
                        let hr_d = unsafe {
                            let f: unsafe extern "system" fn(*mut c_void, *mut i32) -> HResult =
                                core::mem::transmute(info.vtable_slot(7));
                            f(info.0, ptr::from_mut(&mut drain_status))
                        };
                        match classify_async_drain_poll(hr_d, drain_status) {
                            AsyncDrainPoll::Drained => {
                                drained = true;
                                break;
                            }
                            AsyncDrainPoll::FailedClosed => {
                                drained = false;
                                break;
                            }
                            AsyncDrainPoll::StillRunning => {
                                thread::sleep(Duration::from_millis(5));
                            }
                        }
                    }
                    if !drained {
                        // Still running in OS threadpool: never scrub streams / RoUninitialize /
                        // FreeLibrary(combase.dll) underneath a live WinRT async callback.
                        api.suppress_unload.set(true);
                    }
                    return Err(if is_aborted {
                        String::from(viewer_ui::pdf_err_winrt_cancelled(active_lang()))
                    } else {
                        String::from(viewer_ui::pdf_err_winrt_timeout(active_lang()))
                    });
                }
                thread::sleep(Duration::from_millis(2));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_two_page_pdf() -> Vec<u8> {
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n");
        let mut offsets = Vec::new();

        let objs: [&[u8]; 5] = [
            b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
            b"2 0 obj\n<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>\nendobj\n",
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 260] /Contents 5 0 R >>\nendobj\n",
            b"4 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 260] >>\nendobj\n",
            b"5 0 obj\n<< /Length 28 >>\nstream\n0.2 0.4 0.8 rg 20 20 160 100 re f\nendstream\nendobj\n",
        ];
        for obj in objs {
            offsets.push(pdf.len());
            pdf.extend_from_slice(obj);
        }

        let xref_pos = pdf.len();
        pdf.extend_from_slice(b"xref\n0 6\n0000000000 65535 f \n");
        for off in offsets {
            let line = format!("{off:010} 00000 n \n");
            pdf.extend_from_slice(line.as_bytes());
        }
        let trailer = format!("trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n");
        pdf.extend_from_slice(trailer.as_bytes());
        pdf
    }

    #[test]
    fn winrt_pdf_renders_two_pages_in_memory_and_wipes_cleanly() {
        let pdf_bytes = build_minimal_two_page_pdf();
        let mut session =
            WinRtPdfSession::open_from_memory(&pdf_bytes).expect("WinRT Windows.Data.Pdf render");
        assert_eq!(session.page_count(), 2);
        assert_eq!(session.current_page(), 0);
        assert!(session.page_image.has_image());
        let (w0, h0) = session.page_image.effective_dimensions();
        assert!(w0 >= 64 && h0 >= 64, "unexpected page 0 dims: {w0}x{h0}");
        assert!(session.page_image.total_pixel_bytes() > 0);

        assert!(session.next_page().expect("next page"));
        assert_eq!(session.current_page(), 1);
        assert!(session.page_image.has_image());

        session.zoom_in().expect("zoom in");
        assert_eq!(session.zoom_pct(), 125);
        let (w_zoom, _) = session.page_image.effective_dimensions();
        assert!(w_zoom > w0, "zoomed width {w_zoom} should exceed {w0}");

        session.wipe_and_close();
        assert!(!session.page_image.has_image());
        assert_eq!(session.page_image.total_pixel_bytes(), 0);
    }

    #[test]
    fn winrt_pdf_rejects_corrupted_bytes_with_russian_message() {
        let err = WinRtPdfSession::open_from_memory(b"%PDF-1.4\nCORRUPT_GARBAGE")
            .err()
            .expect("corrupted pdf must fail");
        assert!(
            err.contains("PDF") || err.contains("Windows"),
            "expected honest Russian error, got: {err}"
        );
    }

    #[test]
    fn crt2_m3_async_drain_classifier_fails_closed_on_negative_hresult_and_suppresses_raw_zeroize()
    {
        // 1. Any negative HRESULT MUST fail closed (`FailedClosed`), even if `status` looks terminal.
        assert_eq!(
            classify_async_drain_poll(-0x7FFF_FFFF, 1),
            AsyncDrainPoll::FailedClosed
        );
        assert_eq!(
            classify_async_drain_poll(-1, 2),
            AsyncDrainPoll::FailedClosed
        );
        assert_eq!(
            classify_async_drain_poll(-1, 0),
            AsyncDrainPoll::FailedClosed
        );

        // 2. Only `hr >= 0` with terminal `AsyncStatus` (`1..=3`) reports `Drained`.
        assert_eq!(classify_async_drain_poll(0, 1), AsyncDrainPoll::Drained);
        assert_eq!(classify_async_drain_poll(0, 2), AsyncDrainPoll::Drained);
        assert_eq!(classify_async_drain_poll(0, 3), AsyncDrainPoll::Drained);
        assert_eq!(
            classify_async_drain_poll(0, 0),
            AsyncDrainPoll::StillRunning
        );
        assert_eq!(
            classify_async_drain_poll(0, 4),
            AsyncDrainPoll::StillRunning
        );

        // 3. `RawBufferZeroGuard` zeroes buffer when `suppress_unload == false`, and skips
        //    zeroization strictly when `suppress_unload == true` (undrained WinRT timeout).
        let suppress_false = Cell::new(false);
        let mut buf_scrub = [0xA5u8; 32];
        {
            let _guard = RawBufferZeroGuard {
                suppress_unload: &suppress_false,
                ptr: buf_scrub.as_mut_ptr(),
                len: buf_scrub.len(),
            };
        }
        assert!(
            buf_scrub.iter().all(|&b| b == 0),
            "buffer must be zeroized when WinRT async drained cleanly"
        );

        let suppress_true = Cell::new(true);
        let mut buf_preserved = [0x5Au8; 32];
        {
            let _guard = RawBufferZeroGuard {
                suppress_unload: &suppress_true,
                ptr: buf_preserved.as_mut_ptr(),
                len: buf_preserved.len(),
            };
        }
        assert!(
            buf_preserved.iter().all(|&b| b == 0x5A),
            "buffer must NOT be mutated while undrained WinRT async may still hold references"
        );
    }

    #[test]
    fn crt8_m1_stalled_pdf_worker_wipe_and_close_returns_within_deadline_and_wipes_payload_and_page(
    ) {
        use std::sync::Condvar;

        let stall_gate = Arc::new((Mutex::new(false), Condvar::new()));
        let stall_bg = Arc::clone(&stall_gate);
        let aborted = Arc::new(AtomicBool::new(false));
        let owned_pdf = Arc::new(Mutex::new(Zeroizing::new(Vec::new())));

        // Simulate a wedged OS WinRT `Windows.Data.Pdf` MTA worker that ignores `Shutdown`.
        let worker = thread::spawn(move || {
            let (lock, cv) = &*stall_bg;
            let mut released = lock.lock().expect("lock gate");
            while !*released {
                released = cv.wait(released).expect("wait gate");
            }
        });

        let mut session = WinRtPdfSession::new_stalled_for_test(
            b"CRT8_M1_STALLED_WINRT_PDF_SECRET_CANARY",
            Arc::clone(&aborted),
            Arc::clone(&owned_pdf),
            worker,
        );
        assert!(session.page_image.has_image());
        assert!(!owned_pdf.lock().expect("lock owned_pdf").is_empty());

        let started = Instant::now();
        session.wipe_and_close();
        let elapsed = started.elapsed();

        assert!(
            elapsed <= Duration::from_millis(1800),
            "CRT8-M1: WinRtPdfSession::wipe_and_close() must return within bounded deadline on stalled worker, took {elapsed:?}"
        );
        assert!(
            aborted.load(Ordering::Acquire),
            "CRT8-M1: aborted flag must be set"
        );
        assert!(
            !session.page_image.has_image() && session.page_image.total_pixel_bytes() == 0,
            "CRT8-M1: rendered PDF page_image must be wiped immediately"
        );
        assert!(
            owned_pdf.lock().expect("lock owned_pdf").is_empty(),
            "CRT8-M1: shared owned_pdf bytes must be zeroized & cleared immediately even while worker is wedged"
        );

        // Unblock test thread cleanly before exit.
        {
            let (lock, cv) = &*stall_gate;
            let mut released = lock.lock().expect("unlock gate");
            *released = true;
            cv.notify_all();
        }
    }

    #[test]
    fn crt8_m1_crt9_l07_stage_locked_pdf_zeroizes_and_releases_lock_before_async_write() {
        let secret = b"%PDF-1.7 CRT9_L07_LOCK_RELEASE_BEFORE_WRITEASYNC";
        let owned_pdf = Arc::new(Mutex::new(Zeroizing::new(secret.to_vec())));
        let aborted = Arc::new(AtomicBool::new(false));
        let mut dst = Zeroizing::new(vec![0u8; secret.len()]);

        // SAFETY: `dst` is a disjoint writable buffer of exact length `secret.len()`.
        unsafe {
            stage_locked_pdf_into_raw_buf(&owned_pdf, &aborted, dst.as_mut_ptr(), secret.len())
                .expect("stage PDF bytes into WinRT IBuffer");
        }
        assert_eq!(dst.as_slice(), secret);

        // Immediately after staging (strictly before any `put_Length` / `WriteAsync` / wait),
        // `try_lock()` MUST succeed without contention AND `owned_pdf` MUST already be empty.
        let guard = owned_pdf
            .try_lock()
            .expect("CRT9-L07: owned_pdf mutex must already be released before async write");
        assert!(
            guard.is_empty(),
            "CRT9-L07: owned_pdf must already be zeroized and cleared before async write"
        );
        drop(guard);

        // Aborted staging MUST zeroize/clear `owned_pdf` and refuse to copy into `dst`.
        let owned_aborted = Arc::new(Mutex::new(Zeroizing::new(secret.to_vec())));
        let aborted_true = Arc::new(AtomicBool::new(true));
        let mut untouched = vec![0xAAu8; secret.len()];
        // SAFETY: `untouched` is a disjoint writable buffer of length `secret.len()`.
        let err = unsafe {
            stage_locked_pdf_into_raw_buf(
                &owned_aborted,
                &aborted_true,
                untouched.as_mut_ptr(),
                secret.len(),
            )
            .expect_err("aborted staging must return Err")
        };
        assert_eq!(err, viewer_ui::pdf_err_open_cancelled(active_lang()));
        assert!(untouched.iter().all(|&b| b == 0xAA));
        assert!(owned_aborted
            .try_lock()
            .expect("unlocked after abort")
            .is_empty());
    }

    #[test]
    fn crt10_l15_winrt_pdf_error_messages_are_localized_russian() {
        let e1 = format_winrt_hstring_overflow_ru();
        let e2 = format_winrt_hstring_error_ru(-2_147_024_882); // 0x8007000E E_OUTOFMEMORY
        let e3 = format_winrt_async_info_error_ru(-2_147_467_259); // 0x80004005 E_FAIL
        let e4 = format_winrt_pdf_op_error_ru(-2_147_024_809); // 0x80070057 E_INVALIDARG

        assert_eq!(e1, "Переполнение длины строки WinRT HSTRING.");
        assert_eq!(e2, "Ошибка создания строки WinRT HSTRING (код 0x8007000E).");
        assert_eq!(e3, "Ошибка состояния WinRT AsyncInfo (код 0x80004005).");
        assert_eq!(e4, "Ошибка операции WinRT PDF (код 0x80070057).");

        for msg in [&e1, &e2, &e3, &e4] {
            assert!(!msg.contains("HSTRING overflow"));
            assert!(!msg.contains("WinRT HSTRING error"));
            assert!(!msg.contains("WinRT AsyncInfo error"));
            assert!(!msg.contains("HRESULT 0x"));
        }
    }
}
