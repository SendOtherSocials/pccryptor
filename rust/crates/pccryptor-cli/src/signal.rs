use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

static CANCEL_FLAG: AtomicBool = AtomicBool::new(false);

const CLEANUP_GRACE_WINDOW: Duration = Duration::from_millis(4_500);

struct CleanupBarrier {
    done: Mutex<bool>,
    cvar: Condvar,
}

impl CleanupBarrier {
    const fn new() -> Self {
        Self {
            done: Mutex::new(false),
            cvar: Condvar::new(),
        }
    }

    fn reset(&self) {
        if let Ok(mut guard) = self.done.lock() {
            *guard = false;
        }
    }

    fn signal_complete(&self) {
        if let Ok(mut guard) = self.done.lock() {
            *guard = true;
            self.cvar.notify_all();
        }
    }

    fn wait_for_complete(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let Ok(mut guard) = self.done.lock() else {
            return false;
        };
        while !*guard {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let remaining = deadline.saturating_duration_since(now);
            match self.cvar.wait_timeout(guard, remaining) {
                Ok((next_guard, wait_res)) => {
                    guard = next_guard;
                    if wait_res.timed_out() {
                        return *guard;
                    }
                }
                Err(_) => return false,
            }
        }
        true
    }
}

static CLEANUP_BARRIER: OnceLock<CleanupBarrier> = OnceLock::new();

fn global_cleanup_barrier() -> &'static CleanupBarrier {
    CLEANUP_BARRIER.get_or_init(CleanupBarrier::new)
}

/// RAII guard dropped at the very end of `main()` to unblock the Windows console close/logoff/
/// shutdown handler once secret zeroization, echo restoration, and atomic temp cleanup finish
/// (`EXT-15`).
pub struct CleanupGuard;

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        global_cleanup_barrier().signal_complete();
    }
}

/// Returns `true` for terminal Windows console control events where returning immediately from
/// `SetConsoleCtrlHandler` terminates the process before `main()` finishes cleanup (`EXT-15`).
#[cfg(any(windows, test))]
#[must_use]
const fn is_termination_ctrl_event(ctrl_type: u32) -> bool {
    // Win32 constants: CTRL_CLOSE_EVENT = 2, CTRL_LOGOFF_EVENT = 5, CTRL_SHUTDOWN_EVENT = 6.
    matches!(ctrl_type, 2 | 5 | 6)
}

/// Returns a reference to the process-wide cooperative cancellation flag.
#[must_use]
pub fn cancel_flag() -> &'static AtomicBool {
    &CANCEL_FLAG
}

/// Waits for `barrier` up to `timeout` and invokes `on_timeout_wipe` before process termination if
/// the grace window expires (`CRT6-L03`).
#[cfg(any(windows, test))]
fn wait_termination_cleanup_or_wipe<F: FnOnce()>(
    barrier: &CleanupBarrier,
    timeout: Duration,
    on_timeout_wipe: F,
) -> bool {
    let completed = barrier.wait_for_complete(timeout);
    if !completed {
        on_timeout_wipe();
    }
    completed
}

/// Installs the OS console Ctrl-C / Ctrl-Break / Close / Logoff / Shutdown handler so interruption
/// cancels active workers cleanly without leaving `.tmp` files or corrupted targets on disk, and
/// returns an RAII [`CleanupGuard`] that must remain alive until `main()` finishes cleanup
/// (`EXT-15`).
#[must_use]
pub fn install_ctrl_c_handler() -> CleanupGuard {
    global_cleanup_barrier().reset();

    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::BOOL;
        use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;

        /// # Safety
        /// Invoked by Windows on its console control thread; updates atomic flag and waits on
        /// process-static `Condvar` until `CleanupGuard::drop` (bounded by `CLEANUP_GRACE_WINDOW`),
        /// falling back to `emergency_wipe_all_secrets()` if the grace window expires (`CRT6-L03`).
        // SAFETY: Win32 `PHANDLER_ROUTINE` callback (`extern "system"`).
        unsafe extern "system" fn handler(ctrl_type: u32) -> BOOL {
            CANCEL_FLAG.store(true, Ordering::SeqCst);
            if is_termination_ctrl_event(ctrl_type) {
                let _ = wait_termination_cleanup_or_wipe(
                    global_cleanup_barrier(),
                    CLEANUP_GRACE_WINDOW,
                    pccryptor_core::emergency_wipe_all_secrets,
                );
            }
            1
        }

        // SAFETY: `handler` is an `extern "system"` callback safe to execute on the OS control
        // thread; `Add = 1` registers it with the Win32 console host.
        let installed = unsafe { SetConsoleCtrlHandler(Some(handler), 1) };
        if installed == 0 {
            let _ = writeln!(
                io::stderr(),
                "{}",
                crate::i18n_cli::warn_ctrl_c_handler_failed(crate::i18n_cli::cli_lang())
            );
        }
    }

    CleanupGuard
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn ext15_cleanup_barrier_waits_for_signal_and_times_out_bounded() {
        let barrier = Arc::new(CleanupBarrier::new());
        let b_worker = Arc::clone(&barrier);
        let handle = thread::spawn(move || {
            thread::sleep(Duration::from_millis(25));
            b_worker.signal_complete();
        });
        let started = Instant::now();
        assert!(
            barrier.wait_for_complete(Duration::from_secs(2)),
            "barrier must wake when cleanup completes"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "barrier should wake promptly after signal"
        );
        handle.join().expect("join worker");

        let never_done = CleanupBarrier::new();
        let t0 = Instant::now();
        assert!(
            !never_done.wait_for_complete(Duration::from_millis(40)),
            "barrier must return false when grace window elapses"
        );
        assert!(t0.elapsed() >= Duration::from_millis(30));

        assert!(!is_termination_ctrl_event(0)); // CTRL_C_EVENT
        assert!(!is_termination_ctrl_event(1)); // CTRL_BREAK_EVENT
        assert!(is_termination_ctrl_event(2)); // CTRL_CLOSE_EVENT
        assert!(is_termination_ctrl_event(5)); // CTRL_LOGOFF_EVENT
        assert!(is_termination_ctrl_event(6)); // CTRL_SHUTDOWN_EVENT
    }

    #[test]
    fn crt6_l03_termination_timeout_invokes_emergency_wipe_callback() {
        let done_barrier = CleanupBarrier::new();
        done_barrier.signal_complete();
        let wiped_when_done = AtomicBool::new(false);
        assert!(wait_termination_cleanup_or_wipe(
            &done_barrier,
            Duration::from_millis(50),
            || wiped_when_done.store(true, Ordering::SeqCst),
        ));
        assert!(
            !wiped_when_done.load(Ordering::SeqCst),
            "emergency wipe must not run when normal cleanup finished within grace window"
        );

        let hung_barrier = CleanupBarrier::new();
        let wiped_on_timeout = AtomicBool::new(false);
        assert!(!wait_termination_cleanup_or_wipe(
            &hung_barrier,
            Duration::from_millis(25),
            || wiped_on_timeout.store(true, Ordering::SeqCst),
        ));
        assert!(
            wiped_on_timeout.load(Ordering::SeqCst),
            "CRT6-L03: timeout during CTRL_CLOSE/LOGOFF/SHUTDOWN must invoke emergency wipe"
        );
    }
}
