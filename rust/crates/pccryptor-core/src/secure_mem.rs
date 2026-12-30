use std::alloc::{GlobalAlloc, Layout, System};
use std::fmt;
use std::ptr::NonNull;
use std::sync::atomic::{compiler_fence, AtomicBool, AtomicU32, AtomicU8, AtomicUsize, Ordering};
use std::sync::Once;
#[cfg(windows)]
use std::sync::{Mutex, OnceLock};

use zeroize::Zeroize;

use crate::error::CryptoError;

/// Fills `dest` with cryptographically strong random bytes from the OS CSPRNG (`CRT-05`).
///
/// Uses `getrandom 0.4` configured with `windows_legacy` -> `KnownDLL`
/// `advapi32.dll!SystemFunction036`, eliminating the static PE IAT import of non-`KnownDLL`
/// `bcrypt.dll`.
///
/// # Errors
/// Returns [`CryptoError::RngFailure`] if the OS CSPRNG reports an error.
pub fn os_csprng_fill(dest: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::fill(dest).map_err(|e| CryptoError::RngFailure(e.to_string()))
}

/// Deterministically scrubs `len` bytes starting at `ptr` using scalar volatile byte writes
/// (unrolled 8x) followed by a `SeqCst` compiler fence to defeat dead-store elimination without
/// reading potentially uninitialized memory (`KB-06-R5-03`).
///
/// # Safety
/// `ptr` must be valid for writes of `len` contiguous bytes and exclusively owned by the caller.
#[inline]
unsafe fn scrub_raw_memory(mut ptr: *mut u8, mut len: usize) {
    while len >= 8 {
        // SAFETY: `ptr` is valid for at least 8 writable bytes.
        unsafe {
            core::ptr::write_volatile(ptr, 0u8);
            core::ptr::write_volatile(ptr.add(1), 0u8);
            core::ptr::write_volatile(ptr.add(2), 0u8);
            core::ptr::write_volatile(ptr.add(3), 0u8);
            core::ptr::write_volatile(ptr.add(4), 0u8);
            core::ptr::write_volatile(ptr.add(5), 0u8);
            core::ptr::write_volatile(ptr.add(6), 0u8);
            core::ptr::write_volatile(ptr.add(7), 0u8);
            ptr = ptr.add(8);
        }
        len -= 8;
    }
    while len > 0 {
        // SAFETY: `ptr` is valid for at least 1 writable byte.
        unsafe {
            core::ptr::write_volatile(ptr, 0u8);
            ptr = ptr.add(1);
        }
        len -= 1;
    }
    compiler_fence(Ordering::SeqCst);
}

/// Scrubs `[ptr .. ptr + layout.size()]` and delegates deallocation to `inner`.
///
/// # Safety
/// Upholds the same preconditions as [`GlobalAlloc::dealloc`].
#[inline]
unsafe fn zeroizing_dealloc_with<A: GlobalAlloc>(inner: &A, ptr: *mut u8, layout: Layout) {
    if ptr.is_null() || layout.size() == 0 {
        return;
    }
    // SAFETY: Caller upholds `GlobalAlloc::dealloc` preconditions (`ptr` was allocated via
    // `inner` with `layout` and is exclusively owned until `inner.dealloc` completes).
    unsafe {
        scrub_raw_memory(ptr, layout.size());
        inner.dealloc(ptr, layout);
    }
}

/// Allocates a fresh block of `new_size`, copies `min(layout.size(), new_size)` bytes, scrubs
/// the entire old allocation (`layout.size()` bytes), and frees the old block via `inner`.
///
/// # Safety
/// Upholds the same preconditions as [`GlobalAlloc::realloc`].
#[inline]
unsafe fn zeroizing_realloc_with<A: GlobalAlloc>(
    inner: &A,
    ptr: *mut u8,
    layout: Layout,
    new_size: usize,
) -> *mut u8 {
    if new_size == 0 {
        return core::ptr::null_mut();
    }
    let Ok(new_layout) = Layout::from_size_align(new_size, layout.align()) else {
        return core::ptr::null_mut();
    };
    // SAFETY: `new_layout` has non-zero size and the exact power-of-two alignment of `layout`.
    let new_ptr = unsafe { inner.alloc(new_layout) };
    if new_ptr.is_null() {
        // Per `GlobalAlloc::realloc` contract, on OOM the old block MUST remain intact and valid.
        return core::ptr::null_mut();
    }
    let copy_len = layout.size().min(new_size);
    if !ptr.is_null() && copy_len > 0 {
        // SAFETY: `ptr` is valid for `layout.size()` bytes, `new_ptr` is a distinct fresh
        // allocation valid for `new_size` bytes, and `copy_len <= min(layout.size(), new_size)`.
        unsafe {
            core::ptr::copy_nonoverlapping(ptr, new_ptr, copy_len);
        }
    }
    if !ptr.is_null() && layout.size() > 0 {
        // SAFETY: `ptr` is still exclusively owned until `inner.dealloc` below; scrubbing all
        // `layout.size()` bytes guarantees zero plaintext/metadata/key residue across reallocs.
        unsafe {
            scrub_raw_memory(ptr, layout.size());
            inner.dealloc(ptr, layout);
        }
    }
    new_ptr
}

/// Hardened zero-residue global allocator wrapping [`std::alloc::System`] (`KB-06-R5-03`).
///
/// Deterministically scrubs every freed heap allocation on `dealloc` and every previous heap
/// allocation on `realloc` using volatile zero writes + `SeqCst` compiler fence before returning
/// memory to the OS allocator. Complements (never replaces) explicit `Zeroizing` / `LockedBytes` /
/// `VirtualLock` / RAII scrubbing guards inside `pccryptor-core` and `pccryptor-gui`.
#[derive(Debug, Default, Clone, Copy)]
pub struct ZeroizingSystemAllocator;

// SAFETY: Delegates allocation directly to `std::alloc::System` and upholds all `GlobalAlloc`
// alignment, non-overlap, OOM-preservation, and deallocation contracts while deterministically
// scrubbing old/freed blocks with volatile zero stores before releasing them.
unsafe impl GlobalAlloc for ZeroizingSystemAllocator {
    // SAFETY: Caller upholds `GlobalAlloc::alloc` preconditions (non-zero layout size).
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Caller upholds `GlobalAlloc::alloc` preconditions (non-zero layout size).
        unsafe { System.alloc(layout) }
    }

    // SAFETY: Caller upholds `GlobalAlloc::alloc_zeroed` preconditions (non-zero layout size).
    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Caller upholds `GlobalAlloc::alloc_zeroed` preconditions.
        unsafe { System.alloc_zeroed(layout) }
    }

    // SAFETY: Caller upholds `GlobalAlloc::dealloc` preconditions (`ptr` allocated by this allocator).
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Caller upholds `GlobalAlloc::dealloc` preconditions.
        unsafe {
            zeroizing_dealloc_with(&System, ptr, layout);
        }
    }

    // SAFETY: Caller upholds `GlobalAlloc::realloc` preconditions (`ptr` allocated by this allocator).
    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: Caller upholds `GlobalAlloc::realloc` preconditions.
        unsafe { zeroizing_realloc_with(&System, ptr, layout, new_size) }
    }
}

// ============================================================================
// CRT-01 / CRT-02 / CRT-05 / CRT-10: Working Set, Locked Slabs, Emergency Wipe
// & Windows Process Hardening
// ============================================================================

/// Outcome of raising the OS process working set for `VirtualLock` quota (`CRT-01`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WorkingSetStatus {
    pub raised: bool,
    pub min_bytes: usize,
    pub max_bytes: usize,
}

/// Summary of early-startup OS process hardening applied by [`harden_process_startup`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcessHardeningReport {
    /// Bitmask of applied OS hardening mitigations (`HARDEN_*` constants).
    pub flags: u32,
    pub working_set: WorkingSetStatus,
}

impl ProcessHardeningReport {
    pub const DLL_SEARCH_HARDENED: u32 = 1 << 0;
    pub const ERROR_MODE_SET: u32 = 1 << 1;
    pub const WER_FLAGS_SET: u32 = 1 << 2;
    pub const EXCEPTION_FILTER_INSTALLED: u32 = 1 << 3;
    pub const PANIC_HOOK_INSTALLED: u32 = 1 << 4;
    pub const EXTENSION_POINT_DISABLED: u32 = 1 << 5;
    pub const IMAGE_LOAD_HARDENED: u32 = 1 << 6;
    pub const STRICT_HANDLE_CHECK_ENABLED: u32 = 1 << 7;
    pub const DYNAMIC_CODE_PROHIBITED: u32 = 1 << 8;
    pub const PROCESS_DACL_HARDENED: u32 = 1 << 9;
    pub const THREAD_DACL_HARDENED: u32 = 1 << 10;

    #[must_use]
    pub const fn dll_search_hardened(self) -> bool {
        (self.flags & Self::DLL_SEARCH_HARDENED) != 0
    }

    #[must_use]
    pub const fn error_mode_set(self) -> bool {
        (self.flags & Self::ERROR_MODE_SET) != 0
    }

    #[must_use]
    pub const fn wer_flags_set(self) -> bool {
        (self.flags & Self::WER_FLAGS_SET) != 0
    }

    #[must_use]
    pub const fn exception_filter_installed(self) -> bool {
        (self.flags & Self::EXCEPTION_FILTER_INSTALLED) != 0
    }

    #[must_use]
    pub const fn panic_hook_installed(self) -> bool {
        (self.flags & Self::PANIC_HOOK_INSTALLED) != 0
    }

    #[must_use]
    pub const fn extension_point_disabled(self) -> bool {
        (self.flags & Self::EXTENSION_POINT_DISABLED) != 0
    }

    #[must_use]
    pub const fn image_load_hardened(self) -> bool {
        (self.flags & Self::IMAGE_LOAD_HARDENED) != 0
    }

    #[must_use]
    pub const fn strict_handle_check_enabled(self) -> bool {
        (self.flags & Self::STRICT_HANDLE_CHECK_ENABLED) != 0
    }

    #[must_use]
    pub const fn dynamic_code_prohibited(self) -> bool {
        (self.flags & Self::DYNAMIC_CODE_PROHIBITED) != 0
    }

    #[must_use]
    pub const fn process_dacl_hardened(self) -> bool {
        (self.flags & Self::PROCESS_DACL_HARDENED) != 0
    }

    #[must_use]
    pub const fn thread_dacl_hardened(self) -> bool {
        (self.flags & Self::THREAD_DACL_HARDENED) != 0
    }
}

const EMERGENCY_SLAB_SLOTS: usize = 256;
const EMERGENCY_DEDICATED_SLOTS: usize = 2048;
const EMERGENCY_HOOK_SLOTS: usize = 8;

/// Critical startup process-hardening mitigation bitmask monitored by [`critical_startup_mitigations_degraded`]
/// (`CRT6-L05`).
pub const CRITICAL_STARTUP_MITIGATION_MASK: u32 = ProcessHardeningReport::DLL_SEARCH_HARDENED
    | ProcessHardeningReport::WER_FLAGS_SET
    | ProcessHardeningReport::IMAGE_LOAD_HARDENED
    | ProcessHardeningReport::EXTENSION_POINT_DISABLED;

const REG_FREE: u8 = 0;
const REG_CLAIMING: u8 = 1;
const REG_ACTIVE: u8 = 2;
const REG_REMOVING: u8 = 3;

struct EmergencyRegion {
    state: AtomicU8,
    ptr: AtomicUsize,
    len: AtomicUsize,
}

impl EmergencyRegion {
    const fn empty() -> Self {
        Self {
            state: AtomicU8::new(REG_FREE),
            ptr: AtomicUsize::new(0),
            len: AtomicUsize::new(0),
        }
    }
}

static EMERGENCY_SLABS: [EmergencyRegion; EMERGENCY_SLAB_SLOTS] =
    [const { EmergencyRegion::empty() }; EMERGENCY_SLAB_SLOTS];
static EMERGENCY_DEDICATED: [EmergencyRegion; EMERGENCY_DEDICATED_SLOTS] =
    [const { EmergencyRegion::empty() }; EMERGENCY_DEDICATED_SLOTS];
static EMERGENCY_HOOKS: [AtomicUsize; EMERGENCY_HOOK_SLOTS] =
    [const { AtomicUsize::new(0) }; EMERGENCY_HOOK_SLOTS];
static EMERGENCY_WIPING: AtomicBool = AtomicBool::new(false);
static EMERGENCY_WIPE_REGISTRY_OVERFLOWS: AtomicUsize = AtomicUsize::new(0);

static STARTUP_HARDENING_ATTEMPTED: AtomicBool = AtomicBool::new(false);
static STARTUP_HARDENING_FLAGS: AtomicU32 = AtomicU32::new(0);
static VIRTUAL_LOCK_FAILURES: AtomicUsize = AtomicUsize::new(0);
static LAST_VIRTUAL_LOCK_ERROR: AtomicU32 = AtomicU32::new(0);
static PROCESS_DACL_ATTEMPTED: AtomicBool = AtomicBool::new(false);
static PROCESS_DACL_HARDENED_OK: AtomicBool = AtomicBool::new(false);
static LAST_PROCESS_DACL_ERROR: AtomicU32 = AtomicU32::new(0);
static THREAD_DACL_FAILURES: AtomicUsize = AtomicUsize::new(0);
static LAST_THREAD_DACL_ERROR: AtomicU32 = AtomicU32::new(0);
#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
static DLL_LOAD_THREAD_SWEEP_PENDING: AtomicBool = AtomicBool::new(false);
#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
static DLL_NOTIFICATION_INIT: Once = Once::new();
#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
static DLL_NOTIFICATION_COOKIE: AtomicUsize = AtomicUsize::new(0);
#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
static DLL_NOTIFICATION_REGISTERED: AtomicBool = AtomicBool::new(false);
#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
static THREAD_SWEEP_EPOCH: OnceLock<std::time::Instant> = OnceLock::new();
#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
static LAST_THREAD_SWEEP_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static RAYON_GLOBAL_POOL_INIT: Once = Once::new();
static WORKING_SET_MIN_BYTES: AtomicUsize = AtomicUsize::new(0);
static WORKING_SET_MAX_BYTES: AtomicUsize = AtomicUsize::new(0);
static WORKING_SET_RAISED: AtomicBool = AtomicBool::new(false);

/// Records a Protected Thread DACL failure with `Release` publication so any concurrent observer
/// reading [`thread_dacl_failure_count`] (`Acquire`) observes the matching non-zero OS error code
/// (`CRT6-L01`).
#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
fn record_thread_dacl_failure(err_code: u32) {
    let code = if err_code == 0 { 1 } else { err_code };
    LAST_THREAD_DACL_ERROR.store(code, Ordering::Relaxed);
    THREAD_DACL_FAILURES.fetch_add(1, Ordering::Release);
}

/// Returns the bitmask of startup mitigations recorded by [`harden_process_startup`] (`CRT6-L05`).
#[must_use]
pub fn startup_hardening_flags() -> u32 {
    STARTUP_HARDENING_FLAGS.load(Ordering::Acquire)
}

/// Returns the bitmask of critical startup mitigations in [`CRITICAL_STARTUP_MITIGATION_MASK`]
/// that failed during [`harden_process_startup`] (`0` prior to startup or when all succeeded,
/// `CRT6-L05`).
#[must_use]
pub fn missing_critical_startup_mitigations() -> u32 {
    #[cfg(windows)]
    {
        if !STARTUP_HARDENING_ATTEMPTED.load(Ordering::Acquire) {
            return 0;
        }
        CRITICAL_STARTUP_MITIGATION_MASK & !STARTUP_HARDENING_FLAGS.load(Ordering::Acquire)
    }
    #[cfg(not(windows))]
    {
        0
    }
}

/// Reports whether any critical startup process mitigation (`DLL_SEARCH_HARDENED`,
/// `WER_FLAGS_SET`, `IMAGE_LOAD_HARDENED`, `EXTENSION_POINT_DISABLED`) failed (`CRT6-L05`).
#[must_use]
pub fn critical_startup_mitigations_degraded() -> bool {
    missing_critical_startup_mitigations() != 0
}

/// Reports how many times `EMERGENCY_DEDICATED` overflowed and a dedicated locked page could not
/// be registered for emergency crash wipe (`CRT7-L03`).
#[must_use]
pub fn emergency_wipe_registry_overflow_count() -> usize {
    EMERGENCY_WIPE_REGISTRY_OVERFLOWS.load(Ordering::Acquire)
}

/// Reports how many times Win32 `VirtualLock` failed since process startup (`CRT-01`).
#[must_use]
pub fn virtual_lock_failure_count() -> usize {
    VIRTUAL_LOCK_FAILURES.load(Ordering::Acquire)
}

/// Reports the last Win32 error code observed when `VirtualLock` failed (`0` if never failed).
#[must_use]
pub fn last_virtual_lock_os_error() -> u32 {
    LAST_VIRTUAL_LOCK_ERROR.load(Ordering::Relaxed)
}

/// Reports whether the hardened Windows Protected Process DACL (`CRT5-01`) was applied.
#[must_use]
pub fn process_dacl_hardened() -> bool {
    PROCESS_DACL_HARDENED_OK.load(Ordering::Acquire)
}

/// Reports whether startup attempted to install the hardened Windows Protected Process DACL
/// (`CRT5-01`) and failed (always `false` prior to [`harden_process_startup`] or on success).
#[must_use]
pub fn process_dacl_hardening_failed() -> bool {
    PROCESS_DACL_ATTEMPTED.load(Ordering::Acquire)
        && !PROCESS_DACL_HARDENED_OK.load(Ordering::Acquire)
}

/// Reports the last Win32 error code observed if installing the hardened process DACL failed
/// (`0` if never failed).
#[must_use]
pub fn last_process_dacl_os_error() -> u32 {
    LAST_PROCESS_DACL_ERROR.load(Ordering::Relaxed)
}

/// Reports how many times installing the hardened Windows Protected Thread DACL (`CRT5-01` /
/// `CRT6-H1` / `CRT6-L01`) failed since process startup (always `0` on success or in
/// forensic-audit builds).
#[must_use]
pub fn thread_dacl_failure_count() -> usize {
    THREAD_DACL_FAILURES.load(Ordering::Acquire)
}

/// Reports the last Win32 error code (or `NTSTATUS` bit pattern) observed when installing a
/// Protected Thread DACL failed (`0` if never failed).
#[must_use]
pub fn last_thread_dacl_os_error() -> u32 {
    LAST_THREAD_DACL_ERROR.load(Ordering::Relaxed)
}

/// Returns the process working-set status recorded by [`init_secure_memory`].
#[must_use]
pub fn working_set_status() -> WorkingSetStatus {
    WorkingSetStatus {
        raised: WORKING_SET_RAISED.load(Ordering::Acquire),
        min_bytes: WORKING_SET_MIN_BYTES.load(Ordering::Acquire),
        max_bytes: WORKING_SET_MAX_BYTES.load(Ordering::Acquire),
    }
}

/// Registers an async-signal/crash-safe wipe hook (e.g. Protected Clipboard scrub) invoked by
/// [`emergency_wipe_all_secrets`] during an unhandled exception or panic (`CRT-02`).
pub fn register_emergency_wipe_hook(hook: fn()) {
    let addr = hook as usize;
    if addr == 0 {
        return;
    }
    for slot in &EMERGENCY_HOOKS {
        let cur = slot.load(Ordering::Acquire);
        if cur == addr {
            return;
        }
        if cur == 0
            && slot
                .compare_exchange(0, addr, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            return;
        }
    }
}

/// Lock-free emergency scrubber invoked from `SetUnhandledExceptionFilter` and the panic hook
/// before process termination (`CRT-02`).
///
/// Overwrites every registered locked slab and dedicated `VirtualAlloc` secret buffer with zeroes
/// using volatile writes + `SeqCst` fence, then runs registered emergency wipe hooks (such as
/// Protected Clipboard clearing) without acquiring any `Mutex` (zero deadlock risk on crash).
pub fn emergency_wipe_all_secrets() {
    // CRT2-L4: Formal Rust/C++20 Dekker exclusion against `unregister_dedicated_region`:
    // `SeqCst` store to `EMERGENCY_WIPING` followed by `SeqCst` load of `region.state` establishes
    // a total order in `S` so either the emergency wiper observes `REG_REMOVING` or the drop path
    // observes `EMERGENCY_WIPING == true` and skips `VirtualFree`.
    EMERGENCY_WIPING.store(true, Ordering::SeqCst);

    for region in &EMERGENCY_SLABS {
        if region.state.load(Ordering::SeqCst) == REG_ACTIVE {
            let addr = region.ptr.load(Ordering::Acquire);
            let len = region.len.load(Ordering::Acquire);
            if addr != 0 && len > 0 {
                // SAFETY: Registered slabs stay mapped for the lifetime of the process and are
                // `VirtualAlloc`-backed `PAGE_READWRITE` memory of exact size `len`.
                unsafe {
                    scrub_raw_memory(addr as *mut u8, len);
                }
            }
        }
    }

    for region in &EMERGENCY_DEDICATED {
        if region.state.load(Ordering::SeqCst) == REG_ACTIVE {
            let addr = region.ptr.load(Ordering::Acquire);
            let len = region.len.load(Ordering::Acquire);
            if addr != 0 && len > 0 {
                // SAFETY: While `EMERGENCY_WIPING` is `true`, `unregister_dedicated_region` never
                // calls `VirtualFree`, and `state == REG_ACTIVE` guarantees `(addr, len)` is still
                // mapped `PAGE_READWRITE` memory.
                unsafe {
                    scrub_raw_memory(addr as *mut u8, len);
                }
            }
        }
    }

    for slot in &EMERGENCY_HOOKS {
        let addr = slot.load(Ordering::Acquire);
        if addr != 0 {
            // SAFETY: `addr` was exclusively inserted by `register_emergency_wipe_hook(hook: fn())`.
            let hook: fn() = unsafe { core::mem::transmute::<usize, fn()>(addr) };
            hook();
        }
    }
}

#[cfg(windows)]
fn register_emergency_region(table: &[EmergencyRegion], ptr: *mut u8, len: usize) -> Option<usize> {
    if ptr.is_null() || len == 0 {
        return None;
    }
    for (idx, slot) in table.iter().enumerate() {
        if slot
            .state
            .compare_exchange(REG_FREE, REG_CLAIMING, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            slot.ptr.store(ptr as usize, Ordering::Release);
            slot.len.store(len, Ordering::Release);
            slot.state.store(REG_ACTIVE, Ordering::Release);
            return Some(idx);
        }
    }
    None
}

#[cfg(windows)]
fn unregister_dedicated_region(reg_slot: Option<usize>) -> bool {
    if let Some(idx) = reg_slot {
        if let Some(slot) = EMERGENCY_DEDICATED.get(idx) {
            slot.state.store(REG_REMOVING, Ordering::SeqCst);
            if EMERGENCY_WIPING.load(Ordering::SeqCst) {
                return false;
            }
            slot.ptr.store(0, Ordering::Release);
            slot.len.store(0, Ordering::Release);
            slot.state.store(REG_FREE, Ordering::Release);
        }
    }
    !EMERGENCY_WIPING.load(Ordering::SeqCst)
}

/// Raises the Windows process working-set quota via `SetProcessWorkingSetSizeEx` (`CRT-01`).
///
/// Targets `128 MiB` stepping gracefully down to `64 / 32 / 16 MiB` if OS-capped so `VirtualLock`
/// succeeds for large viewer documents, `2 MiB` streaming windows, and `>= 64` concurrent key
/// objects. Idempotent (runs once per process); automatically invoked lazily before the first
/// `VirtualLock` allocation as well as at startup via [`harden_process_startup`].
pub fn init_secure_memory() -> WorkingSetStatus {
    #[cfg(windows)]
    {
        static INIT_WS: Once = Once::new();
        INIT_WS.call_once(raise_process_working_set_windows);
    }
    working_set_status()
}

#[cfg(windows)]
fn raise_process_working_set_windows() {
    use windows_sys::Win32::System::Memory::{
        GetProcessWorkingSetSizeEx, SetProcessWorkingSetSizeEx,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    // Step-down ladder for minimum working set (controls `VirtualLock` quota).
    const TARGET_MINS: [usize; 4] = [
        128 * 1024 * 1024,
        64 * 1024 * 1024,
        32 * 1024 * 1024,
        16 * 1024 * 1024,
    ];
    const MAX_HEADROOM: usize = 64 * 1024 * 1024;

    // SAFETY: `GetCurrentProcess` returns a pseudo-handle valid for the current process.
    let proc_handle = unsafe { GetCurrentProcess() };
    let mut cur_min: usize = 0;
    let mut cur_max: usize = 0;
    let mut cur_flags: u32 = 0;
    // SAFETY: Output pointers are valid writable locals; `proc_handle` is the current process.
    let got = unsafe {
        GetProcessWorkingSetSizeEx(
            proc_handle,
            &raw mut cur_min,
            &raw mut cur_max,
            &raw mut cur_flags,
        )
    };
    if got != 0 {
        WORKING_SET_MIN_BYTES.store(cur_min, Ordering::Release);
        WORKING_SET_MAX_BYTES.store(cur_max, Ordering::Release);
    }

    for &target_min in &TARGET_MINS {
        let new_min = cur_min.max(target_min);
        let new_max = cur_max.max(new_min.saturating_add(MAX_HEADROOM));
        // SAFETY: `proc_handle` is the current process; `flags = 0` keeps soft working-set limits
        // while raising the `VirtualLock` quota without requiring elevated privileges.
        let ok = unsafe { SetProcessWorkingSetSizeEx(proc_handle, new_min, new_max, 0) };
        if ok != 0 {
            WORKING_SET_MIN_BYTES.store(new_min, Ordering::Release);
            WORKING_SET_MAX_BYTES.store(new_max, Ordering::Release);
            WORKING_SET_RAISED.store(true, Ordering::Release);
            return;
        }
    }
}

#[cfg(windows)]
fn apply_dll_search_hardening_windows() -> bool {
    use windows_sys::Win32::System::LibraryLoader::{
        SetDefaultDllDirectories, SetDllDirectoryW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };

    // SAFETY: Restricts default Win32 `LoadLibrary*` search path strictly to `%SystemRoot%\System32`.
    let def_ok = unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) } != 0;
    let empty_w: [u16; 1] = [0];
    // SAFETY: Passing empty string removes CWD from the legacy DLL search path.
    let dir_ok = unsafe { SetDllDirectoryW(empty_w.as_ptr()) } != 0;
    def_ok && dir_ok
}

#[cfg(windows)]
struct LoadedModuleGuard(windows_sys::Win32::Foundation::HMODULE);

#[cfg(windows)]
impl Drop for LoadedModuleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was returned by `LoadLibraryExW` and is freed exactly once (`CRT6-L05`).
            unsafe {
                let _ = windows_sys::Win32::Foundation::FreeLibrary(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn apply_wer_suppression_windows() -> bool {
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };

    // WER_FAULT_REPORTING_NO_UI (0x20) | WER_FAULT_REPORTING_DISABLE_SNAPSHOT_CRASH (0x80)
    // | WER_FAULT_REPORTING_DISABLE_SNAPSHOT_HANG (0x100) | WER_FAULT_REPORTING_FLAG_NOHEAP (0x01)
    // | WER_FAULT_REPORTING_FLAG_NO_HEAP_ON_QUEUE (0x40)
    const WER_FLAGS: u32 = 0x0000_0020 | 0x0000_0080 | 0x0000_0100 | 0x0000_0001 | 0x0000_0040;
    type WerSetFlagsFn = unsafe extern "system" fn(u32) -> i32;

    const KERNEL32_W: [u16; 13] = [
        b'k' as u16,
        b'e' as u16,
        b'r' as u16,
        b'n' as u16,
        b'e' as u16,
        b'l' as u16,
        b'3' as u16,
        b'2' as u16,
        b'.' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        0,
    ];
    const WER_W: [u16; 8] = [
        b'w' as u16,
        b'e' as u16,
        b'r' as u16,
        b'.' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        0,
    ];
    const PROC_NAME: &[u8] = b"WerSetFlags\0";

    for dll_name in [KERNEL32_W.as_ptr(), WER_W.as_ptr()] {
        // SAFETY: `dll_name` is a static NUL-terminated UTF-16 system DLL name loaded strictly
        // from `%SystemRoot%\System32` via `LOAD_LIBRARY_SEARCH_SYSTEM32`.
        let hmod = unsafe {
            LoadLibraryExW(
                dll_name,
                core::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if hmod.is_null() {
            continue;
        }
        // CRT6-L05: Always release the `LoadLibraryExW` refcount via RAII guard.
        let _mod_guard = LoadedModuleGuard(hmod);
        // SAFETY: `PROC_NAME` is NUL-terminated ASCII `"WerSetFlags"`.
        let proc = unsafe { GetProcAddress(hmod, PROC_NAME.as_ptr()) };
        if let Some(raw_fn) = proc {
            // SAFETY: `WerSetFlags` has exact Win32 ABI `extern "system" fn(u32) -> HRESULT (i32)`.
            let wer_set_flags: WerSetFlagsFn = unsafe { core::mem::transmute(raw_fn) };
            // SAFETY: Valid `WER_FAULT_REPORTING_*` bitmask.
            let hr = unsafe { wer_set_flags(WER_FLAGS) };
            if hr >= 0 {
                return true;
            }
        }
    }
    false
}

/// # Safety
/// Win32 `LPTOP_LEVEL_EXCEPTION_FILTER` callback invoked by Windows SEH on unhandled faults;
/// executes only lock-free/atomic memory scrubbing over registered emergency secret regions.
#[cfg(windows)]
unsafe extern "system" fn unhandled_exception_wipe_filter(
    _info: *const windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_POINTERS,
) -> i32 {
    emergency_wipe_all_secrets();
    // EXCEPTION_CONTINUE_SEARCH = 0 (WER UI/snapshots already suppressed via SetErrorMode+WerSetFlags).
    0
}

#[cfg(windows)]
fn apply_process_mitigations_windows(is_cli: bool) -> (bool, bool, bool, bool) {
    use windows_sys::Win32::System::SystemServices::{
        PROCESS_MITIGATION_DYNAMIC_CODE_POLICY, PROCESS_MITIGATION_DYNAMIC_CODE_POLICY_0,
        PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY,
        PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY_0, PROCESS_MITIGATION_IMAGE_LOAD_POLICY,
        PROCESS_MITIGATION_IMAGE_LOAD_POLICY_0, PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY,
        PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY_0,
    };
    use windows_sys::Win32::System::Threading::{
        ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy,
        ProcessStrictHandleCheckPolicy, SetProcessMitigationPolicy,
    };

    let ext_policy = PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY {
        Anonymous: PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY_0 {
            Flags: 0x0000_0001, // DisableExtensionPoints
        },
    };
    // SAFETY: `ext_policy` matches `ProcessExtensionPointDisablePolicy` exact layout and size.
    let ext_ok = unsafe {
        SetProcessMitigationPolicy(
            ProcessExtensionPointDisablePolicy,
            core::ptr::from_ref(&ext_policy).cast(),
            core::mem::size_of_val(&ext_policy),
        )
    } != 0;

    let img_policy = PROCESS_MITIGATION_IMAGE_LOAD_POLICY {
        Anonymous: PROCESS_MITIGATION_IMAGE_LOAD_POLICY_0 {
            // NoRemoteImages (0x1) | NoLowMandatoryLabelImages (0x2) | PreferSystem32Images (0x4)
            Flags: 0x0000_0007,
        },
    };
    // SAFETY: `img_policy` matches `ProcessImageLoadPolicy` exact layout and size.
    let img_ok = unsafe {
        SetProcessMitigationPolicy(
            ProcessImageLoadPolicy,
            core::ptr::from_ref(&img_policy).cast(),
            core::mem::size_of_val(&img_policy),
        )
    } != 0;

    let handle_policy = PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY {
        Anonymous: PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY_0 {
            // RaiseExceptionOnInvalidHandleReference (0x1) | HandleExceptionsPermanentlyEnabled (0x2)
            Flags: 0x0000_0003,
        },
    };
    // SAFETY: `handle_policy` matches `ProcessStrictHandleCheckPolicy` exact layout and size.
    let handle_ok = unsafe {
        SetProcessMitigationPolicy(
            ProcessStrictHandleCheckPolicy,
            core::ptr::from_ref(&handle_policy).cast(),
            core::mem::size_of_val(&handle_policy),
        )
    } != 0;

    let dyn_ok = if is_cli {
        let dyn_policy = PROCESS_MITIGATION_DYNAMIC_CODE_POLICY {
            Anonymous: PROCESS_MITIGATION_DYNAMIC_CODE_POLICY_0 {
                Flags: 0x0000_0001, // ProhibitDynamicCode
            },
        };
        // SAFETY: `dyn_policy` matches `ProcessDynamicCodePolicy` exact layout and size.
        let ok = unsafe {
            SetProcessMitigationPolicy(
                ProcessDynamicCodePolicy,
                core::ptr::from_ref(&dyn_policy).cast(),
                core::mem::size_of_val(&dyn_policy),
            )
        };
        ok != 0
    } else {
        false
    };

    (ext_ok, img_ok, handle_ok, dyn_ok)
}

/// Isolated non-packaged forensic-audit compile marker (`CRT5-01`).
///
/// Embedded ONLY when compiled with `--cfg pccryptor_forensic_allow_vm_read` for Barrier 2
/// `ReadProcessMemory` RAM-wipe verification; production verification rejects any binary
/// containing this marker.
#[cfg(all(windows, pccryptor_forensic_allow_vm_read))]
const FORENSIC_AUDIT_ALLOW_VM_READ_MARKER: &[u8] =
    b"PCCRYPTOR_FORENSIC_AUDIT_ALLOW_VM_READ_NOT_FOR_RELEASE\0";

#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
#[repr(C, align(8))]
struct AlignedDaclBytes<const N: usize>([u8; N]);

#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

/// Static `.rodata` self-relative Windows `SECURITY_DESCRIPTOR` for Protected Thread DACLs
/// (`CRT6-H1`, 100% Loader-Lock-safe: 0 heap allocations, 0 `LoadLibrary`, 0 mutex locks).
///
/// Exact 68-byte layout (`align(8)`):
/// - `SECURITY_DESCRIPTOR_RELATIVE` (20 B): `Revision=1`, `Sbz1=0`,
///   `Control = SE_DACL_PRESENT (0x0004) | SE_DACL_PROTECTED (0x1000) | SE_SELF_RELATIVE (0x8000) = 0x9004`,
///   `Owner=0`, `Group=0`, `Sacl=0`, `Dacl=20`.
/// - `ACL` (8 B at offset 20): `AclRevision=2`, `Sbz1=0`, `AclSize=48`, `AceCount=2`, `Sbz2=0`.
/// - `ACE 1` (20 B at offset 28): `ACCESS_ALLOWED_ACE` (`Type=0`, `Flags=0`, `Size=20`),
///   `Mask = SYNCHRONIZE | THREAD_QUERY_LIMITED_INFORMATION (0x0010_0800)`,
///   `SID = S-1-3-4` (`OWNER RIGHTS`).
/// - `ACE 2` (20 B at offset 48): `ACCESS_ALLOWED_ACE` (`Type=0`, `Flags=0`, `Size=20`),
///   `Mask = THREAD_ALL_ACCESS (0x001F_FFFF)`,
///   `SID = S-1-5-18` (`NT AUTHORITY\SYSTEM`).
#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
const THREAD_PROTECTED_SD: AlignedDaclBytes<68> = AlignedDaclBytes([
    // SECURITY_DESCRIPTOR_RELATIVE (20 bytes)
    0x01, 0x00, 0x04, 0x90, // Revision=1, Sbz1=0, Control=0x9004
    0x00, 0x00, 0x00, 0x00, // Owner=0
    0x00, 0x00, 0x00, 0x00, // Group=0
    0x00, 0x00, 0x00, 0x00, // Sacl=0
    0x14, 0x00, 0x00, 0x00, // Dacl=20
    // ACL header (8 bytes)
    0x02, 0x00, 0x30, 0x00, // AclRevision=2, Sbz1=0, AclSize=48
    0x02, 0x00, 0x00, 0x00, // AceCount=2, Sbz2=0
    // ACE 1: OWNER RIGHTS (S-1-3-4) = 0x0010_0800 (20 bytes)
    0x00, 0x00, 0x14, 0x00, // AceType=0, AceFlags=0, AceSize=20
    0x00, 0x08, 0x10, 0x00, // AccessMask = 0x0010_0800
    0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x04, 0x00, 0x00, 0x00, // S-1-3-4
    // ACE 2: NT AUTHORITY\SYSTEM (S-1-5-18) = 0x001F_FFFF (20 bytes)
    0x00, 0x00, 0x14, 0x00, // AceType=0, AceFlags=0, AceSize=20
    0xFF, 0xFF, 0x1F, 0x00, // AccessMask = 0x001F_FFFF
    0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x12, 0x00, 0x00, 0x00, // S-1-5-18
]);

#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
#[link(name = "ntdll")]
extern "system" {
    fn NtSetSecurityObject(
        handle: windows_sys::Win32::Foundation::HANDLE,
        security_information: u32,
        security_descriptor: *const core::ffi::c_void,
    ) -> i32;
}

/// Loader-Lock-safe PE TLS callback (`CRT6-H1`) registered in `.CRT$XLB` on production
/// `PcCryptor.exe` & `pccryptor-cli.exe` binaries (omitted strictly under
/// `#[cfg(pccryptor_forensic_allow_vm_read)]`).
///
/// Applies [`THREAD_PROTECTED_SD`] directly via `ntdll!NtSetSecurityObject` on `GetCurrentThread()`
/// (`-2isize`) on every `DLL_PROCESS_ATTACH` (`1`) and `DLL_THREAD_ATTACH` (`2`), ensuring 100% of
/// OS-spawned threads (`ntdll!TppWorkerThread`, COM, `WinRT`, Media Foundation, Shell) receive the
/// Protected Thread DACL before running user/COM code — ZERO `LoadLibrary`, ZERO heap allocations,
/// ZERO locks.
///
/// # Safety
/// Invoked by the Windows PE loader (`LdrpCallTlsInitializers`) with the exact Win64
/// `PIMAGE_TLS_CALLBACK` ABI.
#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
pub unsafe extern "system" fn pccryptor_tls_thread_dacl_callback(
    _module: *mut core::ffi::c_void,
    reason: u32,
    _reserved: *mut core::ffi::c_void,
) {
    const DLL_PROCESS_ATTACH: u32 = 1;
    const DLL_THREAD_ATTACH: u32 = 2;
    if reason == DLL_PROCESS_ATTACH || reason == DLL_THREAD_ATTACH {
        // SAFETY: `-2isize` is the Windows kernel `GetCurrentThread()` pseudo-handle and
        // `THREAD_PROTECTED_SD` is an 8-byte-aligned static `.rodata` self-relative
        // `SECURITY_DESCRIPTOR`. `NtSetSecurityObject` is a direct syscall safe under Loader Lock.
        let status = unsafe {
            NtSetSecurityObject(
                (-2isize) as windows_sys::Win32::Foundation::HANDLE,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                core::ptr::from_ref(&THREAD_PROTECTED_SD).cast::<core::ffi::c_void>(),
            )
        };
        if status < 0 {
            record_thread_dacl_failure(status.cast_unsigned());
        }
    }
}

/// Applies [`THREAD_PROTECTED_SD`] via `ntdll!NtSetSecurityObject` to a live thread handle.
#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
fn apply_thread_dacl_handle_windows(
    handle: windows_sys::Win32::Foundation::HANDLE,
) -> Result<(), u32> {
    // SAFETY: `handle` is a valid thread pseudo-handle or `OpenThread(WRITE_DAC)` handle, and
    // `THREAD_PROTECTED_SD` is a valid 8-byte-aligned self-relative `SECURITY_DESCRIPTOR`.
    let status = unsafe {
        NtSetSecurityObject(
            handle,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            core::ptr::from_ref(&THREAD_PROTECTED_SD).cast::<core::ffi::c_void>(),
        )
    };
    if status >= 0 {
        Ok(())
    } else {
        Err(status.cast_unsigned())
    }
}

#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
type LdrDllNotificationFn =
    unsafe extern "system" fn(u32, *const core::ffi::c_void, *mut core::ffi::c_void);

#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
type LdrRegisterDllNotificationFn = unsafe extern "system" fn(
    u32,
    LdrDllNotificationFn,
    *mut core::ffi::c_void,
    *mut *mut core::ffi::c_void,
) -> i32;

/// Loader-Lock-safe `ntdll!LdrRegisterDllNotification` callback (`KB-14I-01`).
///
/// Performs strictly a single atomic store (`DLL_LOAD_THREAD_SWEEP_PENDING = true`) on
/// `LDR_DLL_NOTIFICATION_REASON_LOADED (1)` — ZERO locks, ZERO heap allocations, ZERO syscalls,
/// ZERO `ToolHelp` calls under Loader Lock — so threads created by Windows `LdrpThreadPool` with
/// `THREAD_CREATE_FLAGS_SKIP_THREAD_ATTACH` (which bypass `.CRT$XLB` PE TLS `DLL_THREAD_ATTACH`)
/// are deterministically swept after DLL loading completes.
#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
unsafe extern "system" fn pccryptor_dll_load_notification_callback(
    reason: u32,
    _notification_data: *const core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) {
    const LDR_DLL_NOTIFICATION_REASON_LOADED: u32 = 1;
    if reason == LDR_DLL_NOTIFICATION_REASON_LOADED {
        DLL_LOAD_THREAD_SWEEP_PENDING.store(true, Ordering::Release);
    }
}

/// Registers [`pccryptor_dll_load_notification_callback`] once via `GetModuleHandleW("ntdll.dll")`
/// + `GetProcAddress("LdrRegisterDllNotification")` without altering the static PE IAT (`KB-14I-01`).
#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
fn register_dll_load_thread_sweep_notification_windows() -> bool {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

    DLL_NOTIFICATION_INIT.call_once(|| {
        const NTDLL_W: [u16; 10] = [
            b'n' as u16,
            b't' as u16,
            b'd' as u16,
            b'l' as u16,
            b'l' as u16,
            b'.' as u16,
            b'd' as u16,
            b'l' as u16,
            b'l' as u16,
            0,
        ];
        const LDR_REG_NAME: &[u8] = b"LdrRegisterDllNotification\0";

        // SAFETY: `NTDLL_W` is a static NUL-terminated UTF-16 name for `ntdll.dll`, which is
        // permanently mapped in every Win32 process.
        let ntdll = unsafe { GetModuleHandleW(NTDLL_W.as_ptr()) };
        if ntdll.is_null() {
            // SAFETY: Captures Win32 error code immediately after failed `GetModuleHandleW`.
            record_thread_dacl_failure(unsafe { GetLastError() });
            return;
        }
        // SAFETY: `LDR_REG_NAME` is a static NUL-terminated ASCII export name on `ntdll.dll`.
        let Some(raw_fn) = (unsafe { GetProcAddress(ntdll, LDR_REG_NAME.as_ptr()) }) else {
            // SAFETY: Captures Win32 error code immediately after failed `GetProcAddress`.
            record_thread_dacl_failure(unsafe { GetLastError() });
            return;
        };
        // SAFETY: Function pointer signature matches the exact Win64
        // `ntdll!LdrRegisterDllNotification` ABI.
        let register_fn = unsafe {
            core::mem::transmute::<unsafe extern "system" fn() -> isize, LdrRegisterDllNotificationFn>(
                raw_fn,
            )
        };
        let mut cookie: *mut core::ffi::c_void = core::ptr::null_mut();
        // SAFETY: `flags = 0`, callback performs only a single atomic store, `context = null`, and
        // `cookie` is a valid out pointer for the process lifetime.
        let status = unsafe {
            register_fn(
                0,
                pccryptor_dll_load_notification_callback,
                core::ptr::null_mut(),
                &raw mut cookie,
            )
        };
        if status >= 0 {
            DLL_NOTIFICATION_COOKIE.store(cookie.addr(), Ordering::Release);
            DLL_NOTIFICATION_REGISTERED.store(true, Ordering::Release);
        } else {
            record_thread_dacl_failure(status.cast_unsigned());
        }
    });
    DLL_NOTIFICATION_REGISTERED.load(Ordering::Acquire)
}

/// One-time startup thread sweep (`CRT6-H1`): enumerates all threads currently belonging to
/// `GetCurrentProcessId()` via `CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)` and ensures every
/// pre-existing OS thread has [`THREAD_PROTECTED_SD`] applied.
#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
fn sweep_existing_process_threads_dacl_windows() -> bool {
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcessId, GetCurrentThreadId, OpenThread,
    };

    const WRITE_DAC_ACCESS: u32 = 0x0004_0000;
    // CRT7-L01: Probe each denied thread right bit individually so a partial DACL that denies
    // `WRITE_DAC` and one bit of `0x001A` while granting any other sensitive right fails closed.
    const DENIED_THREAD_RIGHTS: [u32; 11] = [
        0x0001,      // THREAD_TERMINATE
        0x0002,      // THREAD_SUSPEND_RESUME
        0x0008,      // THREAD_GET_CONTEXT
        0x0010,      // THREAD_SET_CONTEXT
        0x0020,      // THREAD_SET_INFORMATION
        0x0040,      // THREAD_QUERY_INFORMATION
        0x0080,      // THREAD_SET_THREAD_TOKEN
        0x0100,      // THREAD_IMPERSONATE
        0x0200,      // THREAD_DIRECT_IMPERSONATION
        0x0002_0000, // READ_CONTROL
        0x0008_0000, // WRITE_OWNER
    ];
    // `THREADENTRY32` offset up to end of `th32OwnerProcessID` (4 * u32 = 16 bytes).
    const MIN_ENTRY_SIZE: u32 = 16;

    // SAFETY: Pure queries of current process and thread IDs.
    let self_pid = unsafe { GetCurrentProcessId() };
    // SAFETY: Pure query of calling thread ID.
    let calling_tid = unsafe { GetCurrentThreadId() };

    // SAFETY: Standard ToolHelp thread snapshot (`TH32CS_SNAPTHREAD`).
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snap.is_null() || snap == INVALID_HANDLE_VALUE {
        // SAFETY: Captures Win32 error code immediately after failed snapshot.
        record_thread_dacl_failure(unsafe { GetLastError() });
        return false;
    }

    let mut all_ok = true;
    let entry_size = u32::try_from(core::mem::size_of::<THREADENTRY32>()).unwrap_or(28);
    let mut entry = THREADENTRY32 {
        dwSize: entry_size,
        cntUsage: 0,
        th32ThreadID: 0,
        th32OwnerProcessID: 0,
        tpBasePri: 0,
        tpDeltaPri: 0,
        dwFlags: 0,
    };

    // SAFETY: `snap` is a valid snapshot handle and `entry.dwSize` is initialized.
    let mut has_entry = unsafe { Thread32First(snap, &raw mut entry) } != 0;
    while has_entry {
        if entry.dwSize >= MIN_ENTRY_SIZE
            && entry.th32OwnerProcessID == self_pid
            && entry.th32ThreadID != calling_tid
        {
            let tid = entry.th32ThreadID;
            // SAFETY: Attempts to open sibling thread in our own process to apply Protected DACL.
            let th = unsafe { OpenThread(WRITE_DAC_ACCESS, 0, tid) };
            if th.is_null() {
                // SAFETY: Captures Win32 error immediately after failed `OpenThread(WRITE_DAC)`.
                let err = unsafe { GetLastError() };
                if err == ERROR_ACCESS_DENIED {
                    // Thread already denies `WRITE_DAC` (expected when PE TLS callback already
                    // hardened it). Confirm every denied thread right bit is individually denied
                    // (`CRT7-L01`).
                    for &right in &DENIED_THREAD_RIGHTS {
                        // SAFETY: Probes sibling thread in our own process for a single denied bit.
                        let probe = unsafe { OpenThread(right, 0, tid) };
                        if !probe.is_null() {
                            // SAFETY: Closes unexpected handle cleanly.
                            unsafe {
                                let _ = CloseHandle(probe);
                            }
                            record_thread_dacl_failure(ERROR_ACCESS_DENIED);
                            all_ok = false;
                            break;
                        }
                        // SAFETY: Captures Win32 error immediately after failed `OpenThread(right)`.
                        let probe_err = unsafe { GetLastError() };
                        if probe_err == ERROR_INVALID_PARAMETER {
                            // Thread exited between snapshot and probe.
                            break;
                        }
                        if probe_err != ERROR_ACCESS_DENIED {
                            record_thread_dacl_failure(probe_err);
                            all_ok = false;
                            break;
                        }
                    }
                } else if err != ERROR_INVALID_PARAMETER {
                    // `ERROR_INVALID_PARAMETER` means the thread exited between snapshot and open.
                    record_thread_dacl_failure(err);
                    all_ok = false;
                }
            } else {
                let res = apply_thread_dacl_handle_windows(th);
                // SAFETY: `th` was returned non-null by `OpenThread`.
                unsafe {
                    let _ = CloseHandle(th);
                }
                if let Err(status) = res {
                    record_thread_dacl_failure(status);
                    all_ok = false;
                }
            }
        }
        entry.dwSize = entry_size;
        // SAFETY: Advances iteration over valid `snap` handle.
        has_entry = unsafe { Thread32Next(snap, &raw mut entry) } != 0;
    }

    // SAFETY: Releases `snap` handle cleanly.
    unsafe {
        let _ = CloseHandle(snap);
    }
    all_ok
}

#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
type InitializeAclFn = unsafe extern "system" fn(*mut u8, u32, u32) -> i32;
#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
type AddAccessAllowedAceFn = unsafe extern "system" fn(*mut u8, u32, u32, *const u8) -> i32;
#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
type SetSecurityInfoFn = unsafe extern "system" fn(
    windows_sys::Win32::Foundation::HANDLE,
    u32,
    u32,
    *const u8,
    *const u8,
    *const u8,
    *const u8,
) -> u32;

#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
struct Advapi32DaclApi {
    hmod: windows_sys::Win32::Foundation::HMODULE,
    initialize_acl: InitializeAclFn,
    add_access_allowed_ace: AddAccessAllowedAceFn,
    set_security_info: SetSecurityInfoFn,
}

#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
impl Drop for Advapi32DaclApi {
    fn drop(&mut self) {
        if !self.hmod.is_null() {
            // SAFETY: `self.hmod` was returned by `LoadLibraryExW` and is freed exactly once.
            unsafe {
                let _ = windows_sys::Win32::Foundation::FreeLibrary(self.hmod);
            }
        }
    }
}

#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
fn load_advapi32_dacl_api() -> Result<Advapi32DaclApi, u32> {
    use windows_sys::Win32::Foundation::{FreeLibrary, GetLastError};
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };

    const ADVAPI32_W: [u16; 13] = [
        b'a' as u16,
        b'd' as u16,
        b'v' as u16,
        b'a' as u16,
        b'p' as u16,
        b'i' as u16,
        b'3' as u16,
        b'2' as u16,
        b'.' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        0,
    ];
    const INIT_ACL_NAME: &[u8] = b"InitializeAcl\0";
    const ADD_ACE_NAME: &[u8] = b"AddAccessAllowedAce\0";
    const SET_SEC_INFO_NAME: &[u8] = b"SetSecurityInfo\0";

    // SAFETY: `ADVAPI32_W` is a static NUL-terminated UTF-16 system DLL name loaded strictly
    // from `%SystemRoot%\System32` via `LOAD_LIBRARY_SEARCH_SYSTEM32`.
    let hmod = unsafe {
        LoadLibraryExW(
            ADVAPI32_W.as_ptr(),
            core::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if hmod.is_null() {
        // SAFETY: Reads thread-local Win32 error code immediately after failed `LoadLibraryExW`.
        return Err(unsafe { GetLastError() });
    }

    // SAFETY: Export names are static NUL-terminated ASCII strings on a valid loaded `advapi32.dll`.
    let (init_proc, add_ace_proc, set_sec_proc) = unsafe {
        (
            GetProcAddress(hmod, INIT_ACL_NAME.as_ptr()),
            GetProcAddress(hmod, ADD_ACE_NAME.as_ptr()),
            GetProcAddress(hmod, SET_SEC_INFO_NAME.as_ptr()),
        )
    };
    let (Some(raw_init), Some(raw_add), Some(raw_set)) = (init_proc, add_ace_proc, set_sec_proc)
    else {
        // SAFETY: Captures Win32 error code and releases `hmod` cleanly.
        let err = unsafe {
            let e = GetLastError();
            let _ = FreeLibrary(hmod);
            e
        };
        return Err(err);
    };

    // SAFETY: Function pointer types match exact Win32 x86_64 `advapi32.dll` ABI signatures.
    let (initialize_acl, add_access_allowed_ace, set_security_info) = unsafe {
        (
            core::mem::transmute::<unsafe extern "system" fn() -> isize, InitializeAclFn>(raw_init),
            core::mem::transmute::<unsafe extern "system" fn() -> isize, AddAccessAllowedAceFn>(
                raw_add,
            ),
            core::mem::transmute::<unsafe extern "system" fn() -> isize, SetSecurityInfoFn>(
                raw_set,
            ),
        )
    };

    Ok(Advapi32DaclApi {
        hmod,
        initialize_acl,
        add_access_allowed_ace,
        set_security_info,
    })
}

/// Installs a Protected Win32 kernel-object DACL (`SE_KERNEL_OBJECT`) on `handle` (`CRT5-01`).
///
/// Replaces the DACL with `DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION`
/// containing strictly two `ACCESS_ALLOWED_ACE` entries:
/// 1. `OWNER RIGHTS` (`S-1-3-4`): `owner_rights_mask` — explicitly stripping implicit owner
///    `READ_CONTROL | WRITE_DAC` so same-user non-elevated processes cannot inspect or escalate.
/// 2. `NT AUTHORITY\SYSTEM` (`S-1-5-18`): `0x001F_FFFF` (`PROCESS_ALL_ACCESS` / `THREAD_ALL_ACCESS`).
#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
fn apply_kernel_object_dacl_windows(
    handle: windows_sys::Win32::Foundation::HANDLE,
    owner_rights_mask: u32,
) -> Result<(), u32> {
    use windows_sys::Win32::Foundation::GetLastError;

    const SE_KERNEL_OBJECT: u32 = 6;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const ACL_REVISION: u32 = 2;
    // STANDARD_RIGHTS_REQUIRED (0x000F_0000) | SYNCHRONIZE (0x0010_0000) | 0xFFFF
    const SYSTEM_ALL_ACCESS: u32 = 0x001F_FFFF;
    const ACL_BUF_LEN: usize = 64;
    const ACL_BUF_LEN_U32: u32 = 64;

    // S-1-3-4 (`OWNER RIGHTS`): Rev=1, SubAuthCount=1, Auth=SECURITY_CREATOR_SID_AUTHORITY (3), SubAuth[0]=4.
    const SID_OWNER_RIGHTS: AlignedDaclBytes<12> =
        AlignedDaclBytes([1, 1, 0, 0, 0, 0, 0, 3, 4, 0, 0, 0]);
    // S-1-5-18 (`NT AUTHORITY\SYSTEM`): Rev=1, SubAuthCount=1, Auth=SECURITY_NT_AUTHORITY (5), SubAuth[0]=18.
    const SID_NT_SYSTEM: AlignedDaclBytes<12> =
        AlignedDaclBytes([1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);

    let api = load_advapi32_dacl_api()?;

    let mut acl_buf = AlignedDaclBytes::<ACL_BUF_LEN>([0u8; ACL_BUF_LEN]);
    // SAFETY: `acl_buf` is 8-byte aligned with exact length `ACL_BUF_LEN_U32` (64 B >= 48 B needed).
    let init_ok =
        unsafe { (api.initialize_acl)(acl_buf.0.as_mut_ptr(), ACL_BUF_LEN_U32, ACL_REVISION) };
    if init_ok == 0 {
        // SAFETY: Reads thread-local Win32 error code immediately after failed `InitializeAcl`.
        return Err(unsafe { GetLastError() });
    }

    // SAFETY: `acl_buf` is an initialized ACL with 56 B remaining and `SID_OWNER_RIGHTS` is a valid
    // 8-byte-aligned 12-byte binary SID (`S-1-3-4`).
    let ace1_ok = unsafe {
        (api.add_access_allowed_ace)(
            acl_buf.0.as_mut_ptr(),
            ACL_REVISION,
            owner_rights_mask,
            SID_OWNER_RIGHTS.0.as_ptr(),
        )
    };
    if ace1_ok == 0 {
        // SAFETY: Reads thread-local Win32 error code immediately after failed `AddAccessAllowedAce`.
        return Err(unsafe { GetLastError() });
    }

    // SAFETY: `acl_buf` has 36 B remaining (>= 20 B ACE) and `SID_NT_SYSTEM` is a valid
    // 8-byte-aligned 12-byte binary SID (`S-1-5-18`).
    let ace2_ok = unsafe {
        (api.add_access_allowed_ace)(
            acl_buf.0.as_mut_ptr(),
            ACL_REVISION,
            SYSTEM_ALL_ACCESS,
            SID_NT_SYSTEM.0.as_ptr(),
        )
    };
    if ace2_ok == 0 {
        // SAFETY: Reads thread-local Win32 error code immediately after failed `AddAccessAllowedAce`.
        return Err(unsafe { GetLastError() });
    }

    // SAFETY: `handle` is a valid current-process or current-thread pseudo-handle and `acl_buf`
    // is a valid initialized DACL with two well-formed ACEs (`S-1-3-4` and `S-1-5-18`).
    let status = unsafe {
        (api.set_security_info)(
            handle,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            core::ptr::null(),
            core::ptr::null(),
            acl_buf.0.as_ptr(),
            core::ptr::null(),
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(status)
    }
}

/// Installs an unconditional Protected Win32 Process DACL on the current process (`CRT5-01`).
///
/// Restricts `OWNER RIGHTS` (`S-1-3-4`) to `SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION |
/// PROCESS_TERMINATE` (`0x0010_1001`) + `SYSTEM` (`S-1-5-18`) = `PROCESS_ALL_ACCESS`.
#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
fn apply_process_dacl_hardening_windows() -> bool {
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    // SYNCHRONIZE (0x0010_0000) | PROCESS_QUERY_LIMITED_INFORMATION (0x0000_1000) | PROCESS_TERMINATE (0x0000_0001)
    const OWNER_RIGHTS_PROCESS_ACCESS: u32 = 0x0010_1001;

    // SAFETY: `GetCurrentProcess` returns a pseudo-handle valid for the current process.
    let proc_handle = unsafe { GetCurrentProcess() };
    // CRT7-L02: Publish `PROCESS_DACL_ATTEMPTED` (`Release`) strictly AFTER storing both
    // `LAST_PROCESS_DACL_ERROR` and `PROCESS_DACL_HARDENED_OK` so concurrent readers never observe
    // a transient false-positive failure or stale error `0`.
    match apply_kernel_object_dacl_windows(proc_handle, OWNER_RIGHTS_PROCESS_ACCESS) {
        Ok(()) => {
            LAST_PROCESS_DACL_ERROR.store(0, Ordering::Relaxed);
            PROCESS_DACL_HARDENED_OK.store(true, Ordering::Release);
            PROCESS_DACL_ATTEMPTED.store(true, Ordering::Release);
            true
        }
        Err(err_code) => {
            let code = if err_code == 0 { 1 } else { err_code };
            LAST_PROCESS_DACL_ERROR.store(code, Ordering::Relaxed);
            PROCESS_DACL_HARDENED_OK.store(false, Ordering::Release);
            PROCESS_DACL_ATTEMPTED.store(true, Ordering::Release);
            false
        }
    }
}

/// Installs an unconditional Protected Win32 Thread DACL on the calling thread (`CRT5-01` /
/// `CRT6-H1`).
///
/// Restricts `OWNER RIGHTS` (`S-1-3-4`) to `SYNCHRONIZE | THREAD_QUERY_LIMITED_INFORMATION`
/// (`0x0010_0800`) + `SYSTEM` (`S-1-5-18`) = `THREAD_ALL_ACCESS` (`0x001F_FFFF`), denying
/// same-user non-elevated `OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
/// THREAD_SUSPEND_RESUME | THREAD_TERMINATE | WRITE_DAC | WRITE_OWNER)` with
/// `ERROR_ACCESS_DENIED (5)`.
#[must_use]
pub fn harden_current_thread_dacl() -> bool {
    #[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
    {
        use windows_sys::Win32::System::Threading::GetCurrentThread;

        // SAFETY: `GetCurrentThread` returns the `-2isize` pseudo-handle valid for the calling
        // thread (always carrying `THREAD_ALL_ACCESS` even after prior DACL restriction).
        let thread_handle = unsafe { GetCurrentThread() };
        match apply_thread_dacl_handle_windows(thread_handle) {
            Ok(()) => true,
            Err(status_code) => {
                record_thread_dacl_failure(status_code);
                false
            }
        }
    }
    #[cfg(all(windows, pccryptor_forensic_allow_vm_read))]
    {
        let _ = core::hint::black_box(FORENSIC_AUDIT_ALLOW_VM_READ_MARKER.as_ptr());
        let _ = THREAD_DACL_FAILURES.load(Ordering::Relaxed);
        false
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Reports whether the Loader-Lock-safe `ntdll!LdrRegisterDllNotification` thread-sweep hook
/// (`KB-14I-01`) is active in this process.
#[must_use]
pub fn dll_load_notification_registered() -> bool {
    #[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
    {
        DLL_NOTIFICATION_REGISTERED.load(Ordering::Acquire)
            && DLL_NOTIFICATION_COOKIE.load(Ordering::Acquire) != 0
    }
    #[cfg(all(windows, pccryptor_forensic_allow_vm_read))]
    {
        let _ = core::hint::black_box(FORENSIC_AUDIT_ALLOW_VM_READ_MARKER.as_ptr());
        let _ = THREAD_DACL_FAILURES.load(Ordering::Relaxed);
        false
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
fn monotonic_sweep_ms() -> u64 {
    let epoch = THREAD_SWEEP_EPOCH.get_or_init(std::time::Instant::now);
    let ms = u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
    ms.max(1)
}

/// Sweeps all live sibling threads and applies [`THREAD_PROTECTED_SD`] (`KB-14I-01`).
///
/// Hardens Windows `LdrpThreadPool` (`ntdll!TppWorkerThread`) workers created with
/// `THREAD_CREATE_FLAGS_SKIP_THREAD_ATTACH` (which bypass `.CRT$XLB` PE TLS `DLL_THREAD_ATTACH`)
/// after startup, idle pool respawn, or dynamic DLL/COM/MF/WinRT loads.
///
/// Clears any pending `LdrRegisterDllNotification` flag strictly *before* taking the `ToolHelp`
/// snapshot so concurrent DLL loads during the sweep re-arm the flag for the next tick.
/// Returns `false` under `#[cfg(pccryptor_forensic_allow_vm_read)]` or non-Windows.
#[must_use]
pub fn sweep_process_threads_dacl() -> bool {
    #[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
    {
        let _ = DLL_LOAD_THREAD_SWEEP_PENDING.swap(false, Ordering::AcqRel);
        LAST_THREAD_SWEEP_MS.store(monotonic_sweep_ms(), Ordering::Release);
        sweep_existing_process_threads_dacl_windows()
    }
    #[cfg(all(windows, pccryptor_forensic_allow_vm_read))]
    {
        let _ = core::hint::black_box(FORENSIC_AUDIT_ALLOW_VM_READ_MARKER.as_ptr());
        let _ = THREAD_DACL_FAILURES.load(Ordering::Relaxed);
        false
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Throttled process-wide thread DACL sweep (`KB-14I-01` / `CRT6-H1`).
///
/// Immediately sweeps whenever `LdrRegisterDllNotification` flagged a pending DLL load; otherwise
/// runs [`sweep_existing_process_threads_dacl_windows`] at most once per `min_interval_ms`
/// milliseconds using a lock-free monotonic `AtomicU64` timestamp (`compare_exchange` prevents
/// redundant concurrent sweeps across `rayon` workers). Ensures late-spawning Windows
/// `LdrpThreadPool` (`THREAD_CREATE_FLAGS_SKIP_THREAD_ATTACH`) workers never stay unhardened
/// across CLI `stdin`/console waits, KDFs, or quiet (`-q`) streaming operations.
#[must_use]
pub fn sweep_process_threads_dacl_throttled(min_interval_ms: u64) -> bool {
    #[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
    {
        if DLL_LOAD_THREAD_SWEEP_PENDING.load(Ordering::Acquire)
            && DLL_LOAD_THREAD_SWEEP_PENDING.swap(false, Ordering::AcqRel)
        {
            LAST_THREAD_SWEEP_MS.store(monotonic_sweep_ms(), Ordering::Release);
            return sweep_existing_process_threads_dacl_windows();
        }
        let now_ms = monotonic_sweep_ms();
        let last_ms = LAST_THREAD_SWEEP_MS.load(Ordering::Acquire);
        if last_ms != 0 && now_ms.saturating_sub(last_ms) < min_interval_ms {
            return false;
        }
        if LAST_THREAD_SWEEP_MS
            .compare_exchange(last_ms, now_ms, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return false;
        }
        let _ = DLL_LOAD_THREAD_SWEEP_PENDING.swap(false, Ordering::AcqRel);
        sweep_existing_process_threads_dacl_windows()
    }
    #[cfg(all(windows, pccryptor_forensic_allow_vm_read))]
    {
        let _ = min_interval_ms;
        let _ = core::hint::black_box(FORENSIC_AUDIT_ALLOW_VM_READ_MARKER.as_ptr());
        let _ = THREAD_DACL_FAILURES.load(Ordering::Relaxed);
        false
    }
    #[cfg(not(windows))]
    {
        let _ = min_interval_ms;
        false
    }
}

/// Fast-path conditional thread DACL sweep triggered by DLL loads (`KB-14I-01`).
///
/// Checks the atomic flag armed by `ntdll!LdrRegisterDllNotification`
/// (`LDR_DLL_NOTIFICATION_REASON_LOADED`) and runs [`sweep_process_threads_dacl`] strictly when a
/// DLL was loaded since the previous sweep.
///
/// Returns `true` when a pending DLL-load notification was drained and 100% of enumerated sibling
/// threads verified/applied `THREAD_PROTECTED_SD`; returns `false` on the zero-syscall clean path,
/// on sweep failure, or in forensic-audit / non-Windows builds.
#[must_use]
pub fn sweep_process_threads_dacl_if_dll_loaded() -> bool {
    #[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
    {
        if !DLL_LOAD_THREAD_SWEEP_PENDING.load(Ordering::Acquire) {
            return false;
        }
        if DLL_LOAD_THREAD_SWEEP_PENDING.swap(false, Ordering::AcqRel) {
            LAST_THREAD_SWEEP_MS.store(monotonic_sweep_ms(), Ordering::Release);
            return sweep_existing_process_threads_dacl_windows();
        }
        false
    }
    #[cfg(all(windows, pccryptor_forensic_allow_vm_read))]
    {
        let _ = core::hint::black_box(FORENSIC_AUDIT_ALLOW_VM_READ_MARKER.as_ptr());
        let _ = THREAD_DACL_FAILURES.load(Ordering::Relaxed);
        false
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Lazily hardens `rayon`'s global thread pool via `start_handler` (`CRT5-01` / `KB-14E-01`).
///
/// Installs [`harden_current_thread_dacl`] on every spawned global crypto worker thread before it
/// processes any password, KDF state, key schedule, or plaintext stripe. When the caller is already
/// executing inside a custom `rayon::ThreadPool` (such as `engine::run_in_pool` with `--threads N`,
/// which installs the same `start_handler`), this returns immediately without spawning idle
/// global-pool threads.
pub fn ensure_rayon_pool_hardened() {
    let _ = sweep_process_threads_dacl_if_dll_loaded();
    if rayon::current_thread_index().is_some() {
        return;
    }
    RAYON_GLOBAL_POOL_INIT.call_once(|| {
        let res = rayon::ThreadPoolBuilder::new()
            .start_handler(|_| {
                let _ = harden_current_thread_dacl();
            })
            .build_global();
        #[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
        if res.is_err() {
            let cur_err = LAST_THREAD_DACL_ERROR.load(Ordering::Relaxed);
            record_thread_dacl_failure(if cur_err == 0 { 1 } else { cur_err });
        }
        #[cfg(not(all(windows, not(pccryptor_forensic_allow_vm_read))))]
        let _ = res;
        // KB-14I-01 / CRT6-H1: One-time post-pool-init sweep catches any late startup Windows
        // `LdrpThreadPool` (`SKIP_THREAD_ATTACH`) worker before KDF/Threefish begins without
        // adding steady-state ToolHelp snapshot overhead to the hot Threefish chunk loop.
        let _ = sweep_process_threads_dacl();
    });
}

/// Isolated non-packaged Barrier 2 forensic-audit stub (`CRT5-01`).
///
/// Compiled ONLY when `--cfg pccryptor_forensic_allow_vm_read` is explicitly passed so the
/// external `ReadProcessMemory` RAM-wipe verifier can scan process memory in `rust/target/forensic-ram-audit/`.
#[cfg(all(windows, pccryptor_forensic_allow_vm_read))]
const fn apply_process_dacl_hardening_windows() -> bool {
    let _ = core::hint::black_box(FORENSIC_AUDIT_ALLOW_VM_READ_MARKER.as_ptr());
    false
}

/// Applies earliest-startup OS process hardening (`CRT-01`, `CRT-02`, `CRT-05`, `CRT-10`, `CRT5-01`):
/// 1. Restricts Win32 DLL search order strictly to `%SystemRoot%\System32` (`SetDefaultDllDirectories` + `SetDllDirectoryW("")`).
/// 2. Suppresses WER crash dialogs/MiniDumps (`SetErrorMode` + System32-pinned `WerSetFlags`) and installs
///    both `SetUnhandledExceptionFilter` and a Rust panic hook that deterministically wipe all
///    registered locked secret slabs, dedicated locked buffers, and protected clipboard before exit.
/// 3. Enables runtime `SetProcessMitigationPolicy` (`ExtensionPointDisable`, `ImageLoad`,
///    `StrictHandleCheck`, and `DynamicCode` for CLI).
/// 4. Installs an unconditional Protected Win32 Process DACL (`OWNER RIGHTS S-1-3-4 = 0x0010_1001`
///    + `SYSTEM S-1-5-18 = PROCESS_ALL_ACCESS`) via System32-pinned `advapi32.dll!SetSecurityInfo`.
/// 5. Raises the process working-set quota via `SetProcessWorkingSetSizeEx` for `VirtualLock`.
///
/// Must be called as the VERY FIRST statement in `main()` of both `PcCryptor.exe` and `pccryptor-cli.exe`.
pub fn harden_process_startup(is_cli: bool) -> ProcessHardeningReport {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Diagnostics::Debug::{
            SetErrorMode, SetUnhandledExceptionFilter, SEM_FAILCRITICALERRORS,
            SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX,
        };

        let dll_search_hardened = apply_dll_search_hardening_windows();
        #[cfg(not(pccryptor_forensic_allow_vm_read))]
        let dll_notify_registered = register_dll_load_thread_sweep_notification_windows();
        #[cfg(pccryptor_forensic_allow_vm_read)]
        let dll_notify_registered = false;

        // SAFETY: Pure process-wide error-mode bitmask suppressing Windows crash/missing-file UI.
        let _prev_err_mode = unsafe {
            SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX)
        };
        let error_mode_set = true;

        let wer_flags_set = apply_wer_suppression_windows();

        // SAFETY: `unhandled_exception_wipe_filter` is a valid `extern "system"` filter function.
        let _prev_filter =
            unsafe { SetUnhandledExceptionFilter(Some(unhandled_exception_wipe_filter)) };
        let exception_filter_installed = true;

        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |panic_info| {
            emergency_wipe_all_secrets();
            prev_hook(panic_info);
        }));
        let panic_hook_installed = true;

        let (
            extension_point_disabled,
            image_load_hardened,
            strict_handle_check_enabled,
            dynamic_code_prohibited,
        ) = apply_process_mitigations_windows(is_cli);

        let process_dacl_hardened = apply_process_dacl_hardening_windows();
        let current_thread_hardened = harden_current_thread_dacl();
        let working_set = init_secure_memory();
        let swept_threads_ok = sweep_process_threads_dacl();
        let thread_dacl_hardened =
            current_thread_hardened && swept_threads_ok && dll_notify_registered;
        let mut flags = 0u32;
        if dll_search_hardened {
            flags |= ProcessHardeningReport::DLL_SEARCH_HARDENED;
        }
        if error_mode_set {
            flags |= ProcessHardeningReport::ERROR_MODE_SET;
        }
        if wer_flags_set {
            flags |= ProcessHardeningReport::WER_FLAGS_SET;
        }
        if exception_filter_installed {
            flags |= ProcessHardeningReport::EXCEPTION_FILTER_INSTALLED;
        }
        if panic_hook_installed {
            flags |= ProcessHardeningReport::PANIC_HOOK_INSTALLED;
        }
        if extension_point_disabled {
            flags |= ProcessHardeningReport::EXTENSION_POINT_DISABLED;
        }
        if image_load_hardened {
            flags |= ProcessHardeningReport::IMAGE_LOAD_HARDENED;
        }
        if strict_handle_check_enabled {
            flags |= ProcessHardeningReport::STRICT_HANDLE_CHECK_ENABLED;
        }
        if dynamic_code_prohibited {
            flags |= ProcessHardeningReport::DYNAMIC_CODE_PROHIBITED;
        }
        if process_dacl_hardened {
            flags |= ProcessHardeningReport::PROCESS_DACL_HARDENED;
        }
        if thread_dacl_hardened {
            flags |= ProcessHardeningReport::THREAD_DACL_HARDENED;
        }

        // CRT6-L05: Publish startup mitigation bitmask for fail-closed CLI/GUI observability.
        STARTUP_HARDENING_FLAGS.store(flags, Ordering::Release);
        STARTUP_HARDENING_ATTEMPTED.store(true, Ordering::Release);

        ProcessHardeningReport { flags, working_set }
    }
    #[cfg(not(windows))]
    {
        let _ = is_cli;
        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |panic_info| {
            emergency_wipe_all_secrets();
            prev_hook(panic_info);
        }));
        ProcessHardeningReport {
            flags: ProcessHardeningReport::PANIC_HOOK_INSTALLED,
            ..ProcessHardeningReport::default()
        }
    }
}

// ============================================================================
// CRT-01: Shared `VirtualLock`-ed Slab Pool for Small Fixed-Size Key Objects
// ============================================================================

#[cfg(windows)]
const SLAB_BYTES: usize = 64 * 1024;
#[cfg(windows)]
const MIN_SLAB_SLOT_BYTES: usize = 64;
#[cfg(windows)]
const MAX_SLAB_SLOT_BYTES: usize = 2048;

#[cfg(windows)]
struct LockedSlab {
    base: NonNull<u8>,
    slot_size: usize,
    locked: bool,
    free_slots: Vec<u16>,
}

// SAFETY: Each `LockedSlab` uniquely owns a dedicated 64 KiB `VirtualAlloc` region and hands out
// disjoint slots exclusively guarded by `SLAB_POOL` mutex.
#[cfg(windows)]
unsafe impl Send for LockedSlab {}

#[cfg(windows)]
struct SlabHandle {
    ptr: NonNull<u8>,
    slab_idx: u16,
    slot_idx: u16,
    slot_size: usize,
    locked: bool,
}

// SAFETY: `SlabHandle` uniquely owns a disjoint slot inside a process-lifetime `VirtualAlloc`
// slab; returning it on drop synchronizes via the global `SLAB_POOL` mutex.
#[cfg(windows)]
unsafe impl Send for SlabHandle {}
// SAFETY: Shared references to `SlabHandle` never mutate slab state.
#[cfg(windows)]
unsafe impl Sync for SlabHandle {}

#[cfg(windows)]
struct SlabPoolState {
    slabs: Vec<LockedSlab>,
}

#[cfg(windows)]
impl SlabPoolState {
    const fn new() -> Self {
        Self { slabs: Vec::new() }
    }

    fn alloc_slot(&mut self, byte_len: usize, align: usize) -> Option<SlabHandle> {
        self.alloc_slot_in_table(byte_len, align, &EMERGENCY_SLABS)
    }

    fn alloc_slot_in_table(
        &mut self,
        byte_len: usize,
        align: usize,
        emergency_table: &[EmergencyRegion],
    ) -> Option<SlabHandle> {
        if byte_len == 0 || byte_len > MAX_SLAB_SLOT_BYTES || align > MIN_SLAB_SLOT_BYTES {
            return None;
        }
        let slot_size = byte_len
            .max(MIN_SLAB_SLOT_BYTES)
            .checked_next_power_of_two()?;
        if slot_size > MAX_SLAB_SLOT_BYTES {
            return None;
        }

        for (slab_idx, slab) in self.slabs.iter_mut().enumerate() {
            if slab.slot_size == slot_size {
                if let Some(slot_idx) = slab.free_slots.pop() {
                    let offset = usize::from(slot_idx).checked_mul(slot_size)?;
                    // SAFETY: `offset + slot_size <= SLAB_BYTES` and `slab.base` points to a
                    // `SLAB_BYTES`-byte `VirtualAlloc` region; slot is uniquely owned until freed.
                    let slot_ptr = unsafe { slab.base.as_ptr().add(offset) };
                    // SAFETY: Slot is exclusively owned and valid for `slot_size` writable bytes.
                    unsafe {
                        scrub_raw_memory(slot_ptr, slot_size);
                    }
                    let ptr = NonNull::new(slot_ptr)?;
                    let slab_idx_u16 = u16::try_from(slab_idx).ok()?;
                    return Some(SlabHandle {
                        ptr,
                        slab_idx: slab_idx_u16,
                        slot_idx,
                        slot_size,
                        locked: slab.locked,
                    });
                }
            }
        }

        // CRT7-L03: Cap slab count strictly at `emergency_table.len()` (`EMERGENCY_SLAB_SLOTS` = 256)
        // so slabs never outgrow crash/panic/`CTRL_CLOSE` emergency-wipe coverage; overflow spills
        // cleanly to `alloc_and_lock_page` (`EMERGENCY_DEDICATED`).
        let max_slabs = emergency_table.len().min(usize::from(u16::MAX));
        if self.slabs.len() >= max_slabs {
            return None;
        }
        let (raw, locked) = alloc_and_lock_raw_pages(SLAB_BYTES)?;
        let base = raw.cast::<u8>();
        if register_emergency_region(emergency_table, base.as_ptr(), SLAB_BYTES).is_none() {
            use windows_sys::Win32::System::Memory::{VirtualFree, VirtualUnlock, MEM_RELEASE};
            if locked {
                // SAFETY: `raw` was exclusively locked with `SLAB_BYTES` right above.
                unsafe {
                    let _ = VirtualUnlock(raw.as_ptr(), SLAB_BYTES);
                }
            }
            // SAFETY: `raw` was allocated by `VirtualAlloc` and is unreferenced on early exit.
            unsafe {
                let _ = VirtualFree(raw.as_ptr(), 0, MEM_RELEASE);
            }
            return None;
        }

        let slot_count = SLAB_BYTES / slot_size;
        let mut free_slots = Vec::with_capacity(slot_count.saturating_sub(1));
        for i in (1..slot_count).rev() {
            if let Ok(idx_u16) = u16::try_from(i) {
                free_slots.push(idx_u16);
            }
        }
        let slab_idx_u16 = u16::try_from(self.slabs.len()).ok()?;
        self.slabs.push(LockedSlab {
            base,
            slot_size,
            locked,
            free_slots,
        });
        Some(SlabHandle {
            ptr: base,
            slab_idx: slab_idx_u16,
            slot_idx: 0,
            slot_size,
            locked,
        })
    }

    fn free_slot(&mut self, handle: &SlabHandle) {
        // SAFETY: Caller holds unique ownership of this slot until it is pushed back to `free_slots`.
        unsafe {
            scrub_raw_memory(handle.ptr.as_ptr(), handle.slot_size);
        }
        if let Some(slab) = self.slabs.get_mut(usize::from(handle.slab_idx)) {
            slab.free_slots.push(handle.slot_idx);
        }
    }
}

#[cfg(windows)]
fn slab_pool() -> &'static Mutex<SlabPoolState> {
    static POOL: OnceLock<Mutex<SlabPoolState>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(SlabPoolState::new()))
}

#[cfg(windows)]
fn alloc_slab_slot(byte_len: usize, align: usize) -> Option<SlabHandle> {
    let _ = init_secure_memory();
    let mut guard = slab_pool()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.alloc_slot(byte_len, align)
}

#[cfg(windows)]
fn free_slab_slot(handle: &SlabHandle) {
    let mut guard = slab_pool()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.free_slot(handle);
}

#[cfg(windows)]
fn alloc_and_lock_raw_pages(byte_len: usize) -> Option<(NonNull<core::ffi::c_void>, bool)> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::System::Memory::{
        VirtualAlloc, VirtualLock, MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE,
    };

    if byte_len == 0 {
        return None;
    }
    let _ = init_secure_memory();

    // SAFETY: `VirtualAlloc` with a null base address allocates a fresh, zero-initialized,
    // 64 KiB-aligned virtual memory region isolated on its own OS pages.
    let raw = unsafe {
        VirtualAlloc(
            core::ptr::null(),
            byte_len,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    let ptr = NonNull::new(raw)?;

    // SAFETY: `ptr` is a valid committed allocation of at least `byte_len` bytes owned exclusively
    // by this handle. Locking happens immediately after allocation and BEFORE any secret is copied.
    let locked = unsafe { VirtualLock(ptr.as_ptr(), byte_len) } != 0;
    if !locked {
        // SAFETY: Reads thread-local Win32 error code immediately after failed `VirtualLock`.
        let err = unsafe { GetLastError() };
        LAST_VIRTUAL_LOCK_ERROR.store(err, Ordering::Relaxed);
        VIRTUAL_LOCK_FAILURES.fetch_add(1, Ordering::Release);
    }
    Some((ptr, locked))
}

#[cfg(windows)]
fn register_dedicated_region_tracked(
    table: &[EmergencyRegion],
    overflow_counter: &AtomicUsize,
    ptr: *mut u8,
    len: usize,
) -> Option<usize> {
    let reg_slot = register_emergency_region(table, ptr, len);
    if reg_slot.is_none() && !ptr.is_null() && len > 0 {
        overflow_counter.fetch_add(1, Ordering::Release);
    }
    reg_slot
}

#[cfg(windows)]
fn alloc_and_lock_page(
    byte_len: usize,
) -> Option<(NonNull<core::ffi::c_void>, bool, Option<usize>)> {
    let (ptr, locked) = alloc_and_lock_raw_pages(byte_len)?;
    let reg_slot = register_dedicated_region_tracked(
        &EMERGENCY_DEDICATED,
        &EMERGENCY_WIPE_REGISTRY_OVERFLOWS,
        ptr.as_ptr().cast::<u8>(),
        byte_len,
    );
    Some((ptr, locked, reg_slot))
}

#[cfg(windows)]
fn unlock_and_free_page(
    ptr: NonNull<core::ffi::c_void>,
    byte_len: usize,
    locked: bool,
    reg_slot: Option<usize>,
) -> bool {
    use windows_sys::Win32::System::Memory::{VirtualFree, VirtualUnlock, MEM_RELEASE};

    if !unregister_dedicated_region(reg_slot) {
        // Emergency crash scrubber is actively wiping mapped regions; never unmap underneath it.
        return false;
    }

    let unlocked_ok = if locked {
        // SAFETY: `ptr` and `byte_len` match the exact dedicated region locked in
        // `alloc_and_lock_page`. Because the region occupies dedicated OS pages, unlocking here
        // cannot unlock any sibling secret.
        unsafe { VirtualUnlock(ptr.as_ptr(), byte_len) != 0 }
    } else {
        true
    };

    // SAFETY: `ptr` was allocated by `VirtualAlloc` with `MEM_RESERVE | MEM_COMMIT` and is no
    // longer referenced after this call in `Drop`.
    let _ = unsafe { VirtualFree(ptr.as_ptr(), 0, MEM_RELEASE) };
    unlocked_ok
}

enum ArrayBacking<T> {
    #[cfg(windows)]
    Slab {
        ptr: NonNull<T>,
        handle: SlabHandle,
    },
    #[cfg(windows)]
    Virtual {
        ptr: NonNull<T>,
        byte_len: usize,
        locked: bool,
        reg_slot: Option<usize>,
    },
    Heap(Box<T>),
}

// SAFETY: `ArrayBacking<T>` uniquely owns its underlying allocation (either a disjoint slot on a
// locked slab, dedicated `VirtualAlloc` pages, or a `Box<T>`), so transferring or sharing
// immutable references across threads is sound whenever `T` itself is `Send`/`Sync`.
unsafe impl<T: Send> Send for ArrayBacking<T> {}
// SAFETY: Shared references only allow immutable access to the owned allocation.
unsafe impl<T: Sync> Sync for ArrayBacking<T> {}

enum SliceBacking {
    #[cfg(windows)]
    Slab {
        ptr: NonNull<u8>,
        len: usize,
        handle: SlabHandle,
    },
    #[cfg(windows)]
    Virtual {
        ptr: NonNull<u8>,
        len: usize,
        locked: bool,
        reg_slot: Option<usize>,
    },
    Heap(Box<[u8]>),
}

// SAFETY: `SliceBacking` uniquely owns its underlying byte allocation.
unsafe impl Send for SliceBacking {}
// SAFETY: Shared references only expose `&[u8]`.
unsafe impl Sync for SliceBacking {}

/// Fixed-size secret byte buffer held on `VirtualLock`-ed OS memory (`CRT-01`, `CRT-02`).
///
/// Pooled onto shared locked slabs for `<= 2048 B` secrets to prevent working-set/VA exhaustion,
/// or dedicated OS pages for larger secrets, and zeroized on drop and emergency crash wipe.
pub struct LockedSecret<const N: usize> {
    backing: ArrayBacking<[u8; N]>,
}

impl<const N: usize> LockedSecret<N> {
    /// Allocates a zero-initialized secret buffer on locked OS memory.
    #[must_use]
    pub fn new_zeroed() -> Self {
        #[cfg(windows)]
        {
            if let Some(handle) = alloc_slab_slot(N, core::mem::align_of::<[u8; N]>()) {
                let ptr = handle.ptr.cast::<[u8; N]>();
                return Self {
                    backing: ArrayBacking::Slab { ptr, handle },
                };
            }
            if let Some((raw, locked, reg_slot)) = alloc_and_lock_page(N) {
                return Self {
                    backing: ArrayBacking::Virtual {
                        ptr: raw.cast::<[u8; N]>(),
                        byte_len: N,
                        locked,
                        reg_slot,
                    },
                };
            }
        }
        Self {
            backing: ArrayBacking::Heap(Box::new([0u8; N])),
        }
    }

    /// Allocates a zero-initialized locked buffer and populates it directly in place without
    /// staging an intermediate `[u8; N]` stack copy (`CRT-15`).
    #[must_use]
    pub fn init_in_place<F: FnOnce(&mut [u8; N])>(f: F) -> Self {
        let mut out = Self::new_zeroed();
        f(out.as_mut_array());
        out
    }

    /// Moves a stack array into a pre-locked buffer and immediately zeroizes `src`.
    #[must_use]
    pub fn from_array(mut src: [u8; N]) -> Self {
        let mut out = Self::new_zeroed();
        out.as_mut_slice().copy_from_slice(&src);
        src.zeroize();
        out
    }

    /// Returns a shared slice view of the secret bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.as_array().as_slice()
    }

    /// Returns a mutable slice view of the secret bytes.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.as_mut_array().as_mut_slice()
    }

    /// Returns a fixed-size array reference.
    #[must_use]
    pub fn as_array(&self) -> &[u8; N] {
        match &self.backing {
            #[cfg(windows)]
            ArrayBacking::Slab { ptr, .. } | ArrayBacking::Virtual { ptr, .. } => {
                // SAFETY: `ptr` points to a valid, zero-initialized, properly aligned `[u8; N]`
                // allocation owned by `self` until `Drop`.
                unsafe { ptr.as_ref() }
            }
            ArrayBacking::Heap(b) => b,
        }
    }

    /// Returns a mutable fixed-size array reference.
    pub fn as_mut_array(&mut self) -> &mut [u8; N] {
        match &mut self.backing {
            #[cfg(windows)]
            ArrayBacking::Slab { ptr, .. } | ArrayBacking::Virtual { ptr, .. } => {
                // SAFETY: `self` has exclusive `&mut` access to the valid `[u8; N]` allocation.
                unsafe { ptr.as_mut() }
            }
            ArrayBacking::Heap(b) => b,
        }
    }

    /// Reports whether Win32 `VirtualLock` succeeded for this buffer.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        match &self.backing {
            #[cfg(windows)]
            ArrayBacking::Slab { handle, .. } => handle.locked,
            #[cfg(windows)]
            ArrayBacking::Virtual { locked, .. } => *locked,
            ArrayBacking::Heap(_) => false,
        }
    }
}

impl<const N: usize> Drop for LockedSecret<N> {
    fn drop(&mut self) {
        self.as_mut_slice().zeroize();
        #[cfg(windows)]
        match &mut self.backing {
            ArrayBacking::Slab { handle, .. } => {
                free_slab_slot(handle);
            }
            ArrayBacking::Virtual {
                ptr,
                byte_len,
                locked,
                reg_slot,
            } => {
                let _ = unlock_and_free_page(ptr.cast(), *byte_len, *locked, reg_slot.take());
                *locked = false;
            }
            ArrayBacking::Heap(_) => {}
        }
    }
}

impl<const N: usize> fmt::Debug for LockedSecret<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedSecret")
            .field("len", &N)
            .field("locked", &self.is_locked())
            .field("data", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// Fixed-size secret `u64` schedule held on `VirtualLock`-ed OS memory (slab-pooled for `<= 2048 B`
/// or dedicated OS pages for larger arrays) and zeroized on drop (`CRT-01`, `CRT-02`).
pub struct LockedU64Array<const N: usize> {
    backing: ArrayBacking<[u64; N]>,
}

impl<const N: usize> LockedU64Array<N> {
    /// Allocates a zero-initialized, locked `u64` array.
    #[must_use]
    pub fn new_zeroed() -> Self {
        #[cfg(windows)]
        {
            if let Some(byte_len) = N.checked_mul(core::mem::size_of::<u64>()) {
                if let Some(handle) = alloc_slab_slot(byte_len, core::mem::align_of::<[u64; N]>()) {
                    let ptr = handle.ptr.cast::<[u64; N]>();
                    return Self {
                        backing: ArrayBacking::Slab { ptr, handle },
                    };
                }
                if let Some((raw, locked, reg_slot)) = alloc_and_lock_page(byte_len) {
                    return Self {
                        backing: ArrayBacking::Virtual {
                            ptr: raw.cast::<[u64; N]>(),
                            byte_len,
                            locked,
                            reg_slot,
                        },
                    };
                }
            }
        }
        Self {
            backing: ArrayBacking::Heap(Box::new([0u64; N])),
        }
    }

    /// Returns a shared reference to the underlying array.
    #[must_use]
    pub fn as_array(&self) -> &[u64; N] {
        match &self.backing {
            #[cfg(windows)]
            ArrayBacking::Slab { ptr, .. } | ArrayBacking::Virtual { ptr, .. } => {
                // SAFETY: Both 64-byte-aligned slabs and 64 KiB-aligned `VirtualAlloc` satisfy
                // `align_of::<u64>()` (8), and `self` owns the valid `[u64; N]` until `Drop`.
                unsafe { ptr.as_ref() }
            }
            ArrayBacking::Heap(b) => b,
        }
    }

    /// Returns a mutable reference to the underlying array.
    pub fn as_mut_array(&mut self) -> &mut [u64; N] {
        match &mut self.backing {
            #[cfg(windows)]
            ArrayBacking::Slab { ptr, .. } | ArrayBacking::Virtual { ptr, .. } => {
                // SAFETY: `self` holds exclusive `&mut` access to the valid `[u64; N]` allocation.
                unsafe { ptr.as_mut() }
            }
            ArrayBacking::Heap(b) => b,
        }
    }

    /// Reports whether Win32 `VirtualLock` succeeded for this schedule.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        match &self.backing {
            #[cfg(windows)]
            ArrayBacking::Slab { handle, .. } => handle.locked,
            #[cfg(windows)]
            ArrayBacking::Virtual { locked, .. } => *locked,
            ArrayBacking::Heap(_) => false,
        }
    }
}

impl<const N: usize> Drop for LockedU64Array<N> {
    fn drop(&mut self) {
        self.as_mut_array().zeroize();
        #[cfg(windows)]
        match &mut self.backing {
            ArrayBacking::Slab { handle, .. } => {
                free_slab_slot(handle);
            }
            ArrayBacking::Virtual {
                ptr,
                byte_len,
                locked,
                reg_slot,
            } => {
                let _ = unlock_and_free_page(ptr.cast(), *byte_len, *locked, reg_slot.take());
                *locked = false;
            }
            ArrayBacking::Heap(_) => {}
        }
    }
}

impl<const N: usize> fmt::Debug for LockedU64Array<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedU64Array")
            .field("len", &N)
            .field("locked", &self.is_locked())
            .field("data", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// Fixed-size secret struct held on `VirtualLock`-ed OS memory (slab-pooled for `<= 2048 B` and
/// `align <= 64`, or dedicated OS pages otherwise) BEFORE any key material is written, and
/// zeroized on drop and emergency crash wipe (`CRT-01`, `CRT-02`).
pub(crate) struct LockedBox<T: Zeroize> {
    backing: ArrayBacking<T>,
}

impl<T: Zeroize> LockedBox<T> {
    /// Allocates a zero-initialized locked box for `T`.
    ///
    /// # Safety
    /// Caller must ensure that an all-zero byte representation is a valid value of `T` and
    /// `core::mem::align_of::<T>() <= 4096` (satisfied by 64-byte-aligned slabs for `align <= 64`
    /// and 64 KiB-aligned `VirtualAlloc` otherwise).
    #[must_use]
    pub(crate) unsafe fn new_zeroed_unchecked(fallback: fn() -> T) -> Self {
        const {
            assert!(core::mem::align_of::<T>() <= 4096);
        }
        #[cfg(windows)]
        {
            let byte_len = core::mem::size_of::<T>();
            let align = core::mem::align_of::<T>();
            if let Some(handle) = alloc_slab_slot(byte_len, align) {
                let ptr = handle.ptr.cast::<T>();
                return Self {
                    backing: ArrayBacking::Slab { ptr, handle },
                };
            }
            if let Some((raw, locked, reg_slot)) = alloc_and_lock_page(byte_len) {
                return Self {
                    backing: ArrayBacking::Virtual {
                        ptr: raw.cast::<T>(),
                        byte_len,
                        locked,
                        reg_slot,
                    },
                };
            }
        }
        Self {
            backing: ArrayBacking::Heap(Box::new(fallback())),
        }
    }

    #[must_use]
    pub(crate) fn as_ref(&self) -> &T {
        match &self.backing {
            #[cfg(windows)]
            ArrayBacking::Slab { ptr, .. } | ArrayBacking::Virtual { ptr, .. } => {
                // SAFETY: Both slab slots (64 B aligned) and `VirtualAlloc` (64 KiB aligned)
                // return zeroed memory valid for `T` (enforced by constructor invariant) and owned
                // exclusively by `self` until `Drop`.
                unsafe { ptr.as_ref() }
            }
            ArrayBacking::Heap(b) => b,
        }
    }

    pub(crate) fn as_mut(&mut self) -> &mut T {
        match &mut self.backing {
            #[cfg(windows)]
            ArrayBacking::Slab { ptr, .. } | ArrayBacking::Virtual { ptr, .. } => {
                // SAFETY: `self` holds exclusive `&mut` access to the valid `T` allocation.
                unsafe { ptr.as_mut() }
            }
            ArrayBacking::Heap(b) => b,
        }
    }

    #[must_use]
    pub(crate) const fn is_locked(&self) -> bool {
        match &self.backing {
            #[cfg(windows)]
            ArrayBacking::Slab { handle, .. } => handle.locked,
            #[cfg(windows)]
            ArrayBacking::Virtual { locked, .. } => *locked,
            ArrayBacking::Heap(_) => false,
        }
    }
}

impl<T: Zeroize> Drop for LockedBox<T> {
    fn drop(&mut self) {
        self.as_mut().zeroize();
        #[cfg(windows)]
        match &mut self.backing {
            ArrayBacking::Slab { ptr, handle } => {
                // SAFETY: `ptr` points to a valid initialized `T` exclusively owned by `self`
                // and is never read again before `free_slab_slot` scrubs & recycles the slot
                // (`CRT7-L04`).
                unsafe {
                    core::ptr::drop_in_place(ptr.as_ptr());
                }
                free_slab_slot(handle);
            }
            ArrayBacking::Virtual {
                ptr,
                byte_len,
                locked,
                reg_slot,
            } => {
                // SAFETY: `ptr` points to a valid initialized `T` exclusively owned by `self`
                // and is scrubbed and unmapped immediately after `drop_in_place` (`CRT7-L04`).
                unsafe {
                    core::ptr::drop_in_place(ptr.as_ptr());
                    scrub_raw_memory(ptr.as_ptr().cast::<u8>(), *byte_len);
                }
                let _ = unlock_and_free_page(ptr.cast(), *byte_len, *locked, reg_slot.take());
                *locked = false;
            }
            ArrayBacking::Heap(_) => {}
        }
    }
}

/// Variable-length secret byte buffer held on dedicated page-isolated OS memory.
///
/// Locked via Win32 `VirtualLock` BEFORE copying `src`, registered in the lock-free crash-wipe
/// table (`CRT-02`), and deterministically zeroized before `VirtualUnlock` + `VirtualFree` on drop.
pub struct LockedBytes {
    backing: SliceBacking,
}

impl LockedBytes {
    /// Allocates a zero-initialized, locked buffer of `len` bytes and locks it in RAM
    /// via Win32 `VirtualLock` before any secret bytes are written (`CRT6-L06`: buffers
    /// `<= 2048 B` are pooled onto `EMERGENCY_SLABS`-registered locked slabs, larger buffers use
    /// dedicated page-isolated `VirtualAlloc` regions registered in `EMERGENCY_DEDICATED`).
    #[must_use]
    pub fn new_zeroed(len: usize) -> Self {
        #[cfg(windows)]
        {
            if len > 0 && len <= MAX_SLAB_SLOT_BYTES {
                if let Some(handle) = alloc_slab_slot(len, 1) {
                    return Self {
                        backing: SliceBacking::Slab {
                            ptr: handle.ptr,
                            len,
                            handle,
                        },
                    };
                }
            }
            if let Some((raw, locked, reg_slot)) = alloc_and_lock_page(len) {
                return Self {
                    backing: SliceBacking::Virtual {
                        ptr: raw.cast::<u8>(),
                        len,
                        locked,
                        reg_slot,
                    },
                };
            }
        }
        Self {
            backing: SliceBacking::Heap(vec![0u8; len].into_boxed_slice()),
        }
    }

    /// Allocates page-isolated memory, locks it in RAM, and only THEN copies `src` into it.
    #[must_use]
    pub fn from_slice(src: &[u8]) -> Self {
        let mut out = Self::new_zeroed(src.len());
        out.as_mut_bytes().copy_from_slice(src);
        out
    }

    /// Validates that `bytes` is strict UTF-8 (matching Java `CharsetDecoder` `REPORT` semantics)
    /// and stores a pre-locked page-isolated copy.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidPasswordUtf8`] if `bytes` is not valid UTF-8.
    pub fn from_utf8_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if core::str::from_utf8(bytes).is_err() {
            return Err(CryptoError::InvalidPasswordUtf8);
        }
        Ok(Self::from_slice(bytes))
    }

    /// Copies a UTF-8 string slice into a pre-locked page-isolated secret buffer.
    #[must_use]
    pub fn from_str_secret(s: &str) -> Self {
        Self::from_slice(s.as_bytes())
    }

    /// Returns the secret bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match &self.backing {
            #[cfg(windows)]
            SliceBacking::Slab { ptr, len, .. } | SliceBacking::Virtual { ptr, len, .. } => {
                // SAFETY: `ptr` is a valid committed allocation of at least `*len` bytes owned by
                // `self` until `Drop`.
                unsafe { core::slice::from_raw_parts(ptr.as_ptr(), *len) }
            }
            SliceBacking::Heap(b) => b,
        }
    }

    /// Returns a mutable byte slice view of the locked buffer.
    pub fn as_mut_bytes(&mut self) -> &mut [u8] {
        match &mut self.backing {
            #[cfg(windows)]
            SliceBacking::Slab { ptr, len, .. } | SliceBacking::Virtual { ptr, len, .. } => {
                // SAFETY: `self` has exclusive `&mut` access to `*len` bytes at `ptr`.
                unsafe { core::slice::from_raw_parts_mut(ptr.as_ptr(), *len) }
            }
            SliceBacking::Heap(b) => b,
        }
    }

    /// Deterministically scrubs every byte in the buffer in place using anti-DSE zeroization.
    pub fn zeroize_in_place(&mut self) {
        self.as_mut_bytes().zeroize();
    }

    /// Returns the length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        match &self.backing {
            #[cfg(windows)]
            SliceBacking::Slab { len, .. } | SliceBacking::Virtual { len, .. } => *len,
            SliceBacking::Heap(b) => b.len(),
        }
    }

    /// Returns `true` if empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Reports whether Win32 `VirtualLock` succeeded.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        match &self.backing {
            #[cfg(windows)]
            SliceBacking::Slab { handle, .. } => handle.locked,
            #[cfg(windows)]
            SliceBacking::Virtual { locked, .. } => *locked,
            SliceBacking::Heap(_) => false,
        }
    }
}

impl Drop for LockedBytes {
    fn drop(&mut self) {
        self.as_mut_bytes().zeroize();
        #[cfg(windows)]
        match &mut self.backing {
            SliceBacking::Slab { handle, .. } => {
                free_slab_slot(handle);
            }
            SliceBacking::Virtual {
                ptr,
                len,
                locked,
                reg_slot,
            } => {
                let _ = unlock_and_free_page(ptr.cast(), *len, *locked, reg_slot.take());
                *locked = false;
            }
            SliceBacking::Heap(_) => {}
        }
    }
}

impl fmt::Debug for LockedBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedBytes")
            .field("len", &self.len())
            .field("locked", &self.is_locked())
            .field("data", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_secret_virtual_lock_drop_isolation() {
        let s1 = LockedSecret::<64>::from_array([0xA1; 64]);
        let s2 = LockedSecret::<128>::from_array([0xB2; 128]);
        let u1 = LockedU64Array::<17>::new_zeroed();
        let b1 = LockedBytes::from_str_secret("Sensitive-Password-Canary-2026");

        #[cfg(windows)]
        {
            assert!(s1.is_locked());
            assert!(s2.is_locked());
            assert!(u1.is_locked());
            assert!(b1.is_locked());

            // Drop s1 and verify s2 is STILL genuinely locked and intact.
            drop(s1);
            assert!(s2.is_locked());
            assert_eq!(s2.as_slice(), &[0xB2; 128]);

            // Direct dedicated page-isolation proof: dropping A must NEVER unlock B.
            let (raw_a, locked_a, slot_a) = alloc_and_lock_page(64).expect("alloc A");
            let (raw_b, locked_b, slot_b) = alloc_and_lock_page(64).expect("alloc B");
            assert!(locked_a && locked_b);
            assert!(
                unlock_and_free_page(raw_a, 64, locked_a, slot_a),
                "A must be locked when unlocked"
            );
            assert!(
                unlock_and_free_page(raw_b, 64, locked_b, slot_b),
                "B must STILL be locked after A was unlocked & freed"
            );
        }

        // Empty LockedBytes must work cleanly without panicking.
        let empty = LockedBytes::from_slice(b"");
        assert!(empty.is_empty());
        assert!(!empty.is_locked());
    }

    #[test]
    fn crt01_virtual_lock_succeeds_for_1mib_and_64_concurrent_secrets() {
        let ws = init_secure_memory();
        let big_1mib = LockedBytes::new_zeroed(1024 * 1024);
        let big_2mib = LockedBytes::new_zeroed(2 * 1024 * 1024);
        let mut secrets_64: Vec<LockedSecret<64>> = Vec::with_capacity(64);
        let mut secrets_32: Vec<LockedSecret<32>> = Vec::with_capacity(64);
        for i in 0u8..64 {
            secrets_64.push(LockedSecret::<64>::from_array([i.wrapping_add(1); 64]));
            secrets_32.push(LockedSecret::<32>::from_array([i.wrapping_add(65); 32]));
        }

        #[cfg(windows)]
        {
            assert!(
                ws.raised && ws.min_bytes >= 16 * 1024 * 1024,
                "working set must be raised >= 16 MiB, got {ws:?}"
            );
            assert!(
                big_1mib.is_locked(),
                "1 MiB LockedBytes MUST hold VirtualLock (err={})",
                last_virtual_lock_os_error()
            );
            assert!(
                big_2mib.is_locked(),
                "2 MiB LockedBytes MUST hold VirtualLock (err={})",
                last_virtual_lock_os_error()
            );
            for (idx, s) in secrets_64.iter().enumerate() {
                assert!(
                    s.is_locked(),
                    "concurrent LockedSecret<64> #{idx} must hold VirtualLock"
                );
            }
            for (idx, s) in secrets_32.iter().enumerate() {
                assert!(
                    s.is_locked(),
                    "concurrent LockedSecret<32> #{idx} must hold VirtualLock"
                );
            }
        }
        drop(secrets_64);
        drop(secrets_32);
        drop(big_2mib);
        drop(big_1mib);
    }

    #[test]
    fn crt02_local_emergency_region_table_tracks_and_scrubs_isolated_buffer() {
        // Note: The process-global `emergency_wipe_all_secrets()` test lives in its own isolated
        // integration test binary (`tests/crt02_emergency_wipe.rs`) so it never zeros live slabs
        // of sibling parallel unit tests running inside the same `cargo test --lib` process.
        #[cfg(windows)]
        {
            let local_table: [EmergencyRegion; 4] = [const { EmergencyRegion::empty() }; 4];
            let mut buf = [0x5Au8; 128];
            let slot = register_emergency_region(&local_table, buf.as_mut_ptr(), buf.len());
            assert_eq!(slot, Some(0));
            assert_eq!(local_table[0].state.load(Ordering::Acquire), REG_ACTIVE);
            let ptr = local_table[0].ptr.load(Ordering::Acquire) as *mut u8;
            let len = local_table[0].len.load(Ordering::Acquire);
            // SAFETY: `buf` is live on stack and exclusively owned here.
            unsafe {
                scrub_raw_memory(ptr, len);
            }
            assert!(buf.iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn kb06_r5_03_zeroizing_system_allocator_scrubs_dealloc_and_realloc() {
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

        // 1. Direct `scrub_raw_memory` coverage across all modulo-16 remainders & page sizes.
        for len in [0usize, 1, 7, 15, 16, 17, 31, 32, 33, 255, 4096, 4111] {
            let mut buf = vec![0xA5u8; len];
            // SAFETY: `buf.as_mut_ptr()` is valid for `len` writable bytes.
            unsafe {
                scrub_raw_memory(buf.as_mut_ptr(), len);
            }
            assert!(
                buf.iter().all(|&b| b == 0),
                "scrub_raw_memory left non-zero byte for len={len}"
            );
        }

        // 2. Spy backing allocator proving 100% of freed bytes are ALREADY zero BEFORE `System.dealloc`
        //    on both `dealloc` and `realloc` (grow and shrink).
        struct SpyZeroCheckAlloc {
            verified_deallocs: AtomicUsize,
            non_zero_bytes_seen: AtomicUsize,
        }

        // SAFETY: Wraps `std::alloc::System` and inspects initialized freed blocks strictly
        // before handing them back to `System.dealloc`.
        unsafe impl GlobalAlloc for SpyZeroCheckAlloc {
            // SAFETY: Caller upholds `GlobalAlloc::alloc` preconditions.
            unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
                // SAFETY: Delegated to `System`.
                unsafe { System.alloc(layout) }
            }

            // SAFETY: Caller upholds `GlobalAlloc::dealloc` preconditions (`ptr` from `System`).
            unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
                // SAFETY: `zeroizing_dealloc_with`/`zeroizing_realloc_with` has already written
                // all `layout.size()` bytes with volatile zeros before invoking `inner.dealloc`.
                let slice = unsafe { core::slice::from_raw_parts(ptr, layout.size()) };
                let non_zero = slice.iter().filter(|&&b| b != 0).count();
                self.non_zero_bytes_seen
                    .fetch_add(non_zero, AtomicOrdering::SeqCst);
                self.verified_deallocs.fetch_add(1, AtomicOrdering::SeqCst);
                // SAFETY: Delegated to `System`.
                unsafe { System.dealloc(ptr, layout) }
            }
        }

        let spy = SpyZeroCheckAlloc {
            verified_deallocs: AtomicUsize::new(0),
            non_zero_bytes_seen: AtomicUsize::new(0),
        };

        let layout_a = Layout::from_size_align(67, 8).expect("layout_a");
        // SAFETY: Valid non-zero layout.
        let p1 = unsafe { spy.alloc(layout_a) };
        assert!(!p1.is_null());
        // SAFETY: `p1` is valid for 67 bytes.
        unsafe {
            core::ptr::write_bytes(p1, 0x5A, 67);
        }

        // Grow via `zeroizing_realloc_with`: must preserve all 67 bytes AND scrub old 67-byte block.
        // SAFETY: `p1` was allocated with `layout_a`.
        let p2 = unsafe { zeroizing_realloc_with(&spy, p1, layout_a, 305) };
        assert!(!p2.is_null());
        assert_eq!(spy.verified_deallocs.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(spy.non_zero_bytes_seen.load(AtomicOrdering::SeqCst), 0);
        // SAFETY: First 67 bytes of `p2` were copied from `p1`.
        let prefix = unsafe { core::slice::from_raw_parts(p2, 67) };
        assert!(prefix.iter().all(|&b| b == 0x5A));
        // Fill the newly grown tail as well before shrinking.
        // SAFETY: `p2` is valid for 305 bytes.
        unsafe {
            core::ptr::write_bytes(p2.add(67), 0xC3, 305 - 67);
        }

        // Shrink via `zeroizing_realloc_with`: must preserve first 29 bytes AND scrub ALL 305 old bytes.
        let layout_b = Layout::from_size_align(305, 8).expect("layout_b");
        // SAFETY: `p2` was allocated with `layout_b`.
        let p3 = unsafe { zeroizing_realloc_with(&spy, p2, layout_b, 29) };
        assert!(!p3.is_null());
        assert_eq!(spy.verified_deallocs.load(AtomicOrdering::SeqCst), 2);
        assert_eq!(spy.non_zero_bytes_seen.load(AtomicOrdering::SeqCst), 0);
        // SAFETY: First 29 bytes of `p3` were copied from `p2`.
        let shrunk = unsafe { core::slice::from_raw_parts(p3, 29) };
        assert!(shrunk.iter().all(|&b| b == 0x5A));

        // Final `zeroizing_dealloc_with`: must scrub remaining 29 bytes.
        let layout_c = Layout::from_size_align(29, 8).expect("layout_c");
        // SAFETY: `p3` was allocated with `layout_c`.
        unsafe {
            zeroizing_dealloc_with(&spy, p3, layout_c);
        }
        assert_eq!(spy.verified_deallocs.load(AtomicOrdering::SeqCst), 3);
        assert_eq!(spy.non_zero_bytes_seen.load(AtomicOrdering::SeqCst), 0);

        // 3. Direct smoke check on `ZeroizingSystemAllocator` `GlobalAlloc` methods.
        let alloc = ZeroizingSystemAllocator;
        let l1 = Layout::from_size_align(128, 16).expect("l1");
        // SAFETY: Valid layout.
        let q1 = unsafe { alloc.alloc_zeroed(l1) };
        assert!(!q1.is_null());
        // SAFETY: `alloc_zeroed` initialized all 128 bytes to zero.
        assert!(unsafe { core::slice::from_raw_parts(q1, 128) }
            .iter()
            .all(|&b| b == 0));
        // SAFETY: `q1` is valid for 128 bytes.
        unsafe { core::ptr::write_bytes(q1, 0xEF, 128) };
        // SAFETY: `q1` was allocated with `l1`.
        let q2 = unsafe { alloc.realloc(q1, l1, 256) };
        assert!(!q2.is_null());
        // SAFETY: First 128 bytes of `q2` copied from `q1`.
        assert!(unsafe { core::slice::from_raw_parts(q2, 128) }
            .iter()
            .all(|&b| b == 0xEF));
        let l2 = Layout::from_size_align(256, 16).expect("l2");
        // SAFETY: `q2` was allocated with `l2`.
        unsafe { alloc.dealloc(q2, l2) };
    }

    #[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
    #[test]
    fn crt6_h1_static_thread_sd_is_valid_and_nt_set_security_object_idempotent() {
        use windows_sys::Win32::System::LibraryLoader::{
            GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
        };

        type IsValidSdFn = unsafe extern "system" fn(*const core::ffi::c_void) -> i32;

        const ADVAPI32_W: [u16; 13] = [
            b'a' as u16,
            b'd' as u16,
            b'v' as u16,
            b'a' as u16,
            b'p' as u16,
            b'i' as u16,
            b'3' as u16,
            b'2' as u16,
            b'.' as u16,
            b'd' as u16,
            b'l' as u16,
            b'l' as u16,
            0,
        ];

        // 1. Confirm `IsValidSecurityDescriptor(&THREAD_PROTECTED_SD)` returns TRUE (non-zero).
        // SAFETY: Loads `advapi32.dll` strictly from System32 and releases via RAII guard.
        let hmod = unsafe {
            LoadLibraryExW(
                ADVAPI32_W.as_ptr(),
                core::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        assert!(!hmod.is_null(), "LoadLibraryExW(advapi32.dll) failed");
        let _guard = LoadedModuleGuard(hmod);
        // SAFETY: Valid export name on loaded `advapi32.dll`.
        let proc = unsafe { GetProcAddress(hmod, c"IsValidSecurityDescriptor".as_ptr().cast()) }
            .expect("IsValidSecurityDescriptor export");
        // SAFETY: Exact Win32 ABI signature.
        let is_valid_sd: IsValidSdFn = unsafe { core::mem::transmute(proc) };
        // SAFETY: `THREAD_PROTECTED_SD` is a static 8-byte-aligned 68-byte self-relative SD.
        let valid = unsafe {
            is_valid_sd(core::ptr::from_ref(&THREAD_PROTECTED_SD).cast::<core::ffi::c_void>())
        };
        assert_ne!(
            valid, 0,
            "CRT6-H1: THREAD_PROTECTED_SD failed IsValidSecurityDescriptor"
        );

        // 2. Apply on a dedicated worker thread TWICE (simulating PE TLS callback + MF/defense call)
        //    and assert `NtSetSecurityObject` returns STATUS_SUCCESS (0) both times with 0 failures.
        let before_fails = thread_dacl_failure_count();
        let h = std::thread::spawn(|| {
            assert!(
                harden_current_thread_dacl(),
                "first NtSetSecurityObject on current thread must succeed"
            );
            assert!(
                harden_current_thread_dacl(),
                "second idempotent NtSetSecurityObject on GetCurrentThread(-2) must also succeed"
            );
            // Also exercise the TLS callback entrypoint directly with DLL_THREAD_ATTACH (2).
            // SAFETY: Loader-Lock-safe callback accepts null module/reserved with reason=2.
            unsafe {
                pccryptor_tls_thread_dacl_callback(core::ptr::null_mut(), 2, core::ptr::null_mut());
            }
        });
        h.join().expect("join thread");
        assert_eq!(
            thread_dacl_failure_count(),
            before_fails,
            "CRT6-H1: idempotent thread DACL calls recorded unexpected failure (err=0x{:08X})",
            last_thread_dacl_os_error()
        );
    }

    #[test]
    fn crt6_l01_release_acquire_error_publication_ordering() {
        let count = AtomicUsize::new(0);
        let err = AtomicU32::new(0);
        let err_code = 0xC000_0022u32;
        err.store(err_code, Ordering::Relaxed);
        count.fetch_add(1, Ordering::Release);
        assert_eq!(count.load(Ordering::Acquire), 1);
        assert_eq!(err.load(Ordering::Relaxed), err_code);
    }

    #[test]
    fn crt6_l06_small_locked_bytes_use_slab_pool_and_preserve_isolation() {
        let mut items: Vec<LockedBytes> = Vec::with_capacity(320);
        for i in 0..320usize {
            let mut b = LockedBytes::new_zeroed(128);
            let fill = u8::try_from((i % 251) + 1).expect("byte");
            b.as_mut_bytes().fill(fill);
            #[cfg(windows)]
            assert!(
                b.is_locked(),
                "small slab-backed LockedBytes #{i} must be VirtualLocked"
            );
            items.push(b);
        }
        for (i, b) in items.iter().enumerate() {
            let fill = u8::try_from((i % 251) + 1).expect("byte");
            assert!(b.as_bytes().iter().all(|&v| v == fill));
        }
        drop(items);
    }

    #[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
    #[test]
    fn crt7_l01_startup_thread_sweep_verifies_individual_denied_rights_on_live_sibling() {
        use std::sync::{Arc, Condvar, Mutex};

        let ready = Arc::new((Mutex::new((false, false)), Condvar::new()));
        let ready_bg = Arc::clone(&ready);
        let bg = std::thread::spawn(move || {
            assert!(harden_current_thread_dacl());
            let (lock, cv) = &*ready_bg;
            let mut st = lock.lock().expect("lock");
            st.0 = true;
            cv.notify_all();
            while !st.1 {
                st = cv.wait(st).expect("wait");
            }
        });

        let (lock, cv) = &*ready;
        {
            let mut st = lock.lock().expect("lock");
            while !st.0 {
                st = cv.wait(st).expect("wait ready");
            }
        }
        let sweep_ok = sweep_existing_process_threads_dacl_windows();
        {
            let mut st = lock.lock().expect("lock stop");
            st.1 = true;
            cv.notify_all();
        }
        bg.join().expect("join bg");
        assert!(
            sweep_ok,
            "CRT7-L01: individual-bit OpenThread sweep must pass on hardened sibling threads"
        );
    }

    #[test]
    fn crt7_l02_process_dacl_attempted_published_after_error_and_ok_flags() {
        // Mirrors `apply_process_dacl_hardening_windows()` publication order: error & ok stored
        // strictly BEFORE `attempted.store(true, Release)`.
        let attempted = AtomicBool::new(false);
        let ok = AtomicBool::new(false);
        let err = AtomicU32::new(0);

        err.store(5, Ordering::Relaxed);
        ok.store(false, Ordering::Release);
        attempted.store(true, Ordering::Release);

        assert!(attempted.load(Ordering::Acquire) && !ok.load(Ordering::Acquire));
        assert_eq!(err.load(Ordering::Relaxed), 5);
    }

    #[cfg(windows)]
    #[test]
    fn crt7_l03_slab_pool_caps_at_emergency_table_and_dedicated_overflow_increments_counter() {
        use windows_sys::Win32::System::Memory::{VirtualFree, VirtualUnlock, MEM_RELEASE};

        // 1. Slab pool must cap at `emergency_table.len()` (here 1) and spill cleanly on overflow.
        let table = [const { EmergencyRegion::empty() }; 1];
        let mut pool = SlabPoolState::new();
        let slots_per_slab = SLAB_BYTES / MAX_SLAB_SLOT_BYTES;
        let mut handles = Vec::with_capacity(slots_per_slab);
        for _ in 0..slots_per_slab {
            handles.push(
                pool.alloc_slot_in_table(MAX_SLAB_SLOT_BYTES, 64, &table)
                    .expect("slab #0 slot"),
            );
        }
        assert_eq!(pool.slabs.len(), 1);
        assert!(
            pool.alloc_slot_in_table(MAX_SLAB_SLOT_BYTES, 64, &table)
                .is_none(),
            "CRT7-L03: slab #1 must return None to spill cleanly to dedicated page"
        );
        // Clean up test slab allocation.
        for slab in pool.slabs.drain(..) {
            if slab.locked {
                // SAFETY: Test-owned slab allocation.
                unsafe {
                    let _ = VirtualUnlock(slab.base.as_ptr().cast(), SLAB_BYTES);
                }
            }
            // SAFETY: Test-owned slab allocation.
            unsafe {
                let _ = VirtualFree(slab.base.as_ptr().cast(), 0, MEM_RELEASE);
            }
        }

        // 2. When `emergency_table` is externally full, `alloc_slot_in_table` releases the raw
        //    slab immediately and returns `None`.
        let mut pool2 = SlabPoolState::new();
        assert!(
            pool2
                .alloc_slot_in_table(MAX_SLAB_SLOT_BYTES, 64, &table)
                .is_none(),
            "CRT7-L03: saturated emergency table must not retain unregistered slab"
        );
        assert!(pool2.slabs.is_empty());

        // 3. Dedicated registry overflow counter increments deterministically when full.
        let overflow = AtomicUsize::new(0);
        let mut dummy = [0u8; 16];
        assert!(
            register_dedicated_region_tracked(&table, &overflow, dummy.as_mut_ptr(), 16).is_none()
        );
        assert_eq!(overflow.load(Ordering::Acquire), 1);
        assert_eq!(emergency_wipe_registry_overflow_count(), 0);
    }

    #[test]
    fn crt7_l04_locked_box_runs_drop_glue_on_both_slab_and_virtual_backings() {
        static SMALL_DROPS: AtomicUsize = AtomicUsize::new(0);
        static LARGE_DROPS: AtomicUsize = AtomicUsize::new(0);
        static LARGE_ZEROIZED_BEFORE_DROP: AtomicBool = AtomicBool::new(false);

        struct SmallDropBox {
            secret: [u8; 64],
        }
        impl Zeroize for SmallDropBox {
            fn zeroize(&mut self) {
                self.secret.zeroize();
            }
        }
        impl Drop for SmallDropBox {
            fn drop(&mut self) {
                assert!(self.secret.iter().all(|&b| b == 0));
                SMALL_DROPS.fetch_add(1, Ordering::SeqCst);
            }
        }

        struct LargeDropBox {
            secret: [u8; 4096],
        }
        impl Zeroize for LargeDropBox {
            fn zeroize(&mut self) {
                self.secret.zeroize();
            }
        }
        impl Drop for LargeDropBox {
            fn drop(&mut self) {
                LARGE_ZEROIZED_BEFORE_DROP
                    .store(self.secret.iter().all(|&b| b == 0), Ordering::SeqCst);
                LARGE_DROPS.fetch_add(1, Ordering::SeqCst);
            }
        }

        let before_small = SMALL_DROPS.load(Ordering::SeqCst);
        let before_large = LARGE_DROPS.load(Ordering::SeqCst);

        {
            // SAFETY: All-zero byte representation is valid for `SmallDropBox`.
            let mut small =
                unsafe { LockedBox::new_zeroed_unchecked(|| SmallDropBox { secret: [0u8; 64] }) };
            small.as_mut().secret.fill(0xA5);
            #[cfg(windows)]
            assert!(matches!(small.backing, ArrayBacking::Slab { .. }));
        }
        {
            // SAFETY: All-zero byte representation is valid for `LargeDropBox`.
            let mut large = unsafe {
                LockedBox::new_zeroed_unchecked(|| LargeDropBox {
                    secret: [0u8; 4096],
                })
            };
            large.as_mut().secret.fill(0x5A);
            #[cfg(windows)]
            assert!(matches!(large.backing, ArrayBacking::Virtual { .. }));
        }

        assert_eq!(SMALL_DROPS.load(Ordering::SeqCst), before_small + 1);
        assert_eq!(LARGE_DROPS.load(Ordering::SeqCst), before_large + 1);
        assert!(LARGE_ZEROIZED_BEFORE_DROP.load(Ordering::SeqCst));
    }

    #[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
    #[test]
    fn kb14i_01_throttled_and_rayon_init_thread_dacl_sweep_are_race_free() {
        let before_fails = thread_dacl_failure_count();

        // Unconditional sweep initializes the monotonic timestamp and sweeps cleanly.
        assert!(
            sweep_process_threads_dacl(),
            "unconditional sweep_process_threads_dacl must succeed"
        );
        // Immediate throttled call with large interval must short-circuit without redundant sweep.
        assert!(
            !sweep_process_threads_dacl_throttled(60_000),
            "throttled sweep must short-circuit within active interval"
        );
        // Pending DLL-load notification must bypass the throttle immediately.
        DLL_LOAD_THREAD_SWEEP_PENDING.store(true, Ordering::Release);
        assert!(
            sweep_process_threads_dacl_throttled(60_000),
            "pending DLL-load notification must trigger immediate sweep bypassing throttle"
        );
        assert!(
            !DLL_LOAD_THREAD_SWEEP_PENDING.load(Ordering::Acquire),
            "pending DLL-load notification must be cleared after sweep"
        );
        // Zero-interval throttled call executes immediately and succeeds.
        assert!(
            sweep_process_threads_dacl_throttled(0),
            "zero-interval throttled sweep must execute immediately"
        );
        // Global rayon pool hardening + post-init sweep must record 0 thread DACL failures.
        ensure_rayon_pool_hardened();
        assert_eq!(
            thread_dacl_failure_count(),
            before_fails,
            "KB-14I-01 throttled/rayon-init thread DACL sweep recorded unexpected failure (err=0x{:08X})",
            last_thread_dacl_os_error()
        );
    }
}
