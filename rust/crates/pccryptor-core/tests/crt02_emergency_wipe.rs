//! Isolated process-wide `CRT-02` emergency crash-wipe proof.
//!
//! Runs in its own dedicated integration test binary so invoking `emergency_wipe_all_secrets()`
//! (which deterministically scrubs ALL active `VirtualLock` slabs and dedicated `VirtualAlloc`
//! buffers across the entire process before exit) cannot interfere with sibling unit tests.

use std::sync::atomic::{AtomicBool, Ordering};

use pccryptor_core::{
    critical_startup_mitigations_degraded, emergency_wipe_all_secrets, harden_process_startup,
    last_process_dacl_os_error, last_thread_dacl_os_error, missing_critical_startup_mitigations,
    process_dacl_hardened, process_dacl_hardening_failed, register_emergency_wipe_hook,
    startup_hardening_flags, thread_dacl_failure_count, LockedBytes, LockedSecret,
    CRITICAL_STARTUP_MITIGATION_MASK,
};

#[test]
fn crt02_process_startup_and_emergency_wipe_scrub_slabs_dedicated_and_hooks() {
    static HOOK_CALLED: AtomicBool = AtomicBool::new(false);
    fn test_emergency_hook() {
        HOOK_CALLED.store(true, Ordering::SeqCst);
    }

    let report = harden_process_startup(true);
    #[cfg(windows)]
    {
        assert!(report.dll_search_hardened());
        assert!(report.error_mode_set());
        assert!(report.wer_flags_set());
        assert!(report.exception_filter_installed());
        assert!(report.panic_hook_installed());
        assert!(report.working_set.raised);
        assert!(report.working_set.min_bytes >= 16 * 1024 * 1024);
        assert_eq!(startup_hardening_flags(), report.flags);
        assert_eq!(
            missing_critical_startup_mitigations(),
            CRITICAL_STARTUP_MITIGATION_MASK & !report.flags
        );
        assert_eq!(
            critical_startup_mitigations_degraded(),
            missing_critical_startup_mitigations() != 0
        );
        #[cfg(not(pccryptor_forensic_allow_vm_read))]
        {
            assert!(
                report.process_dacl_hardened(),
                "CRT5-01: harden_process_startup must install protected process DACL (err={})",
                last_process_dacl_os_error()
            );
            assert!(
                report.thread_dacl_hardened(),
                "CRT5-01: harden_process_startup must install protected main thread DACL"
            );
            assert!(process_dacl_hardened());
            assert!(!process_dacl_hardening_failed());
            assert_eq!(last_process_dacl_os_error(), 0);
            assert_eq!(thread_dacl_failure_count(), 0);
            assert_eq!(last_thread_dacl_os_error(), 0);
        }
    }

    register_emergency_wipe_hook(test_emergency_hook);
    let slab_secret = LockedSecret::<64>::from_array([0x5Au8; 64]);
    let mut dedicated_buf = LockedBytes::new_zeroed(8192);
    dedicated_buf.as_mut_bytes().fill(0xA5u8);

    // CRT6-L06: Allocate >300 concurrent `LockedBytes` (both <=2048 B slab-backed and >2048 B
    // dedicated-slot backed) and prove 100% are zeroed by `emergency_wipe_all_secrets()`.
    let mut small_many: Vec<LockedBytes> = Vec::with_capacity(320);
    for _ in 0..320 {
        let mut b = LockedBytes::new_zeroed(256);
        b.as_mut_bytes().fill(0x5Cu8);
        small_many.push(b);
    }
    let mut large_many: Vec<LockedBytes> = Vec::with_capacity(320);
    for _ in 0..320 {
        let mut b = LockedBytes::new_zeroed(4096);
        b.as_mut_bytes().fill(0xC5u8);
        large_many.push(b);
    }

    assert!(slab_secret.as_slice().iter().all(|&b| b == 0x5A));
    assert!(dedicated_buf.as_bytes().iter().all(|&b| b == 0xA5));

    emergency_wipe_all_secrets();

    assert!(
        HOOK_CALLED.load(Ordering::SeqCst),
        "CRT-02: registered emergency wipe hook must execute"
    );
    #[cfg(windows)]
    {
        assert!(
            slab_secret.as_slice().iter().all(|&b| b == 0),
            "CRT-02: active slab-backed LockedSecret must be 100% zeroed"
        );
        assert!(
            dedicated_buf.as_bytes().iter().all(|&b| b == 0),
            "CRT-02: active dedicated LockedBytes must be 100% zeroed"
        );
        for (idx, b) in small_many.iter().enumerate() {
            assert!(
                b.as_bytes().iter().all(|&v| v == 0),
                "CRT6-L06: small slab-backed LockedBytes #{idx} was not zeroed by emergency wipe"
            );
        }
        for (idx, b) in large_many.iter().enumerate() {
            assert!(
                b.as_bytes().iter().all(|&v| v == 0),
                "CRT6-L06: dedicated LockedBytes #{idx} (>256 slots) was not zeroed by emergency wipe"
            );
        }
    }
}
