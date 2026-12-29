//! A stack in locked memory.

use std::mem::size_of;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};

use shrouded::{ExposeMut, Policy, ShroudedBytes};
use zeroize::Zeroize;

use crate::{registers, Error};

/// The size of a stack: at least four times what any operation uses, which
/// `no_operation_uses_a_quarter_of_its_stack` measures. A build without
/// optimization needs more.
///
/// All of it is wiped after each call, which is most of what a call costs.
pub(crate) const SIZE: usize = if cfg!(miri) {
    // It does not switch to it.
    4 << 10
} else if cfg!(debug_assertions) {
    128 << 10
} else {
    32 << 10
};

/// How this crate gets memory for a secret: locked and guarded, or an error.
/// Every such request uses this.
pub(crate) const LOCKED: Policy = Policy::Strict;

/// A stack in locked memory, between two guard pages.
///
/// What runs on it leaves its locals, its spilled registers and those of all
/// it calls there, and [`run`](Self::run) wipes them. What it allocates is
/// still on the heap.
pub(crate) struct LockedStack(ShroudedBytes);

impl LockedStack {
    pub(crate) fn new() -> Result<Self, Error> {
        #[cfg(all(test, windows))]
        tests::allow_more_locks();
        if !registers::CAN_CLEAR {
            return Err(shrouded::ShroudError::Unsupported("this processor's registers".into()).into());
        }
        Ok(Self(ShroudedBytes::new_with_policy(SIZE, LOCKED, |_| {})?))
    }

    /// Runs `work` on this stack, then clears the registers that a call may
    /// leave anything in, and wipes the stack.
    ///
    /// What `work` captures is on the ordinary stack, so it must not be a
    /// secret: capture references to locked memory. `work` returns one byte
    /// at most. A larger result can have unused bytes, and those are copied
    /// to the ordinary stack with it, with whatever secret was there before.
    /// For the same reason, write only plain bytes to ordinary memory.
    ///
    /// Signals wait until it is done. The kernel would otherwise save the
    /// registers for a handler on the thread's alternate signal stack. Those
    /// for a fault in `work` do not wait, except on Linux.
    ///
    /// A panic in `work` goes on in the caller, after the wiping. Its message
    /// is printed from this stack, and one with a backtrace can need more
    /// than there is. The guard page then ends the process.
    pub(crate) fn run(&mut self, work: impl FnOnce() -> Result<(), Failed>) -> Result<(), Error> {
        let memory = self.0.expose_mut();
        let mut result = Ok(());
        let mut panic = None;
        {
            let _signals = BlockedSignals::new()?;
            #[cfg(test)]
            memory.fill(tests::PAINT);
            switch(memory, || {
                match catch_unwind(AssertUnwindSafe(work)) {
                    Ok(done) => result = done,
                    Err(payload) => panic = Some(payload),
                }
                #[cfg(test)]
                tests::before_the_end();
                #[cfg(test)]
                if tests::LEAVE_REGISTERS.get() {
                    return;
                }
                registers::clear();
            });
            #[cfg(test)]
            tests::measure(memory);
            memory.zeroize();
        }
        if let Some(payload) = panic {
            resume_unwind(payload);
        }
        Ok(result?)
    }
}

/// How work on a locked stack failed, in one byte.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Failed {
    StreamEnd,
    Random,
    NotText,
}

const _: () = assert!(size_of::<Result<(), Failed>>() == 1);

impl From<Failed> for Error {
    fn from(failed: Failed) -> Self {
        match failed {
            Failed::StreamEnd => Error::StreamEnd,
            Failed::Random => Error::Random,
            Failed::NotText => Error::NotText,
        }
    }
}

/// Calls `work` with the stack pointer at the end of `memory`, which must
/// have a guard page on each side. `work` must not panic.
#[cfg(all(any(unix, windows), not(miri)))]
fn switch(memory: &mut [u8], work: impl FnOnce()) {
    use corosensei::stack::{Stack, StackPointer};
    use std::ptr::NonNull;

    struct Bounds {
        base: StackPointer,
        limit: StackPointer,
        #[cfg(windows)]
        lowest: usize,
    }

    // SAFETY: `base` and `limit` are the ends of a stack that has a guard
    // page at its low end: `shrouded` makes one on each side of a value, or
    // returns an error under the strict policy. It is longer than the
    // smallest a stack may be, and page-aligned.
    unsafe impl Stack for Bounds {
        fn base(&self) -> StackPointer {
            self.base
        }

        /// The lowest address, the guard page included.
        fn limit(&self) -> StackPointer {
            self.limit
        }

        /// What Windows keeps in the thread block about the stack in use.
        /// Its exception handling looks at nothing outside these bounds.
        #[cfg(windows)]
        fn teb_fields(&self) -> corosensei::stack::StackTebFields {
            corosensei::stack::StackTebFields {
                StackBase: self.base.get(),
                // All of it is committed, so it does not grow.
                StackLimit: self.lowest,
                DeallocationStack: self.limit.get(),
                GuaranteedStackBytes: 0,
            }
        }

        #[cfg(windows)]
        fn update_teb_fields(&mut self, _: usize, _: usize) {}
    }

    let lowest = NonNull::from(&mut *memory).cast::<u8>().addr();
    let bounds = Bounds {
        base: lowest.saturating_add(memory.len()),
        // Of the guard page only its nearest 4 KiB, the least a page has.
        limit: StackPointer::new(lowest.get().saturating_sub(4096)).unwrap_or(lowest),
        #[cfg(windows)]
        lowest: lowest.get(),
    };
    corosensei::on_stack(bounds, work);
}

/// Miri runs no assembly, so it checks everything but the switch. Other
/// systems never get here, as they have no locked memory for a stack.
#[cfg(not(all(any(unix, windows), not(miri))))]
fn switch(_: &mut [u8], work: impl FnOnce()) {
    work();
}

/// The signals of this thread, held back until this drops.
struct BlockedSignals {
    #[cfg(all(unix, not(miri)))]
    before: libc::sigset_t,
}

impl BlockedSignals {
    #[cfg(all(unix, not(miri)))]
    fn new() -> Result<Self, Error> {
        // SAFETY: `sigset_t` is plain data, for which zero is a value. Both
        // sets are locals.
        let (set, before) = unsafe {
            let mut all = std::mem::zeroed();
            let mut before = std::mem::zeroed();
            libc::sigfillset(&mut all);
            // Linux ends a process that faults with the signal blocked.
            // macOS runs the instruction again, for ever.
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            for fault in [
                libc::SIGSEGV,
                libc::SIGBUS,
                libc::SIGILL,
                libc::SIGTRAP,
                libc::SIGFPE,
            ] {
                libc::sigdelset(&mut all, fault);
            }
            (
                libc::pthread_sigmask(libc::SIG_SETMASK, &all, &mut before),
                before,
            )
        };
        if set == 0 {
            Ok(Self { before })
        } else {
            Err(Error::Signals)
        }
    }

    #[cfg(not(all(unix, not(miri))))]
    fn new() -> Result<Self, Error> {
        Ok(Self {})
    }
}

#[cfg(all(unix, not(miri)))]
impl Drop for BlockedSignals {
    fn drop(&mut self) {
        // SAFETY: restores the set that `new` was given.
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &self.before, std::ptr::null_mut()) };
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
pub(crate) mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    /// Fills a stack before a call, to see how much of it the call used.
    pub(super) const PAINT: u8 = 0xa5;

    thread_local! {
        /// Leaves out the clearing, to see what stays without it.
        pub(crate) static LEAVE_REGISTERS: Cell<bool> = const { Cell::new(false) };
        /// The most stack a call of this thread used.
        pub(crate) static DEEPEST: Cell<usize> = const { Cell::new(0) };
        /// Runs on the locked stack at the end of each call of this thread.
        pub(crate) static BEFORE_THE_END: RefCell<Option<Box<dyn FnMut()>>> = const { RefCell::new(None) };
    }

    #[cfg(windows)]
    static DEFAULT_QUOTA: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    /// Tests run at the same time, and so need more than a process has.
    #[cfg(windows)]
    pub(super) fn allow_more_locks() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        if !DEFAULT_QUOTA.load(std::sync::atomic::Ordering::SeqCst) {
            ONCE.call_once(crate::memory_tests::system::allow_more_locks);
        }
    }

    pub(super) fn measure(memory: &[u8]) {
        let unused = memory.iter().take_while(|b| **b == PAINT).count();
        DEEPEST.set(DEEPEST.get().max(memory.len() - unused));
    }

    #[inline(never)]
    pub(super) fn before_the_end() {
        BEFORE_THE_END.with_borrow_mut(|look| {
            if let Some(look) = look {
                look()
            }
        });
    }

    #[test]
    fn a_call_runs_on_the_stack_which_is_then_empty() {
        let mut stack = LockedStack::new().unwrap();
        let mut at = 0usize;
        stack
            .run(|| {
                let local = std::hint::black_box([0xc3u8; 512]);
                at = local.as_ptr() as usize;
                Ok(())
            })
            .unwrap();
        let memory = stack.0.expose_mut();
        assert!(cfg!(miri) || memory.as_ptr_range().contains(&(at as *const u8)));
        assert!(memory.iter().all(|b| *b == 0));
    }

    #[test]
    fn a_failure_comes_back() {
        let mut stack = LockedStack::new().unwrap();
        assert!(matches!(stack.run(|| Err(Failed::NotText)), Err(Error::NotText)));
        assert!(matches!(stack.run(|| Err(Failed::Random)), Err(Error::Random)));
    }

    #[test]
    fn a_panic_wipes_the_stack_and_leaves_it_usable() {
        let mut stack = LockedStack::new().unwrap();
        let caught = catch_unwind(AssertUnwindSafe(|| {
            stack.run(|| {
                std::hint::black_box([0xc3u8; 512]);
                panic!("inside")
            })
        }));
        assert_eq!(*caught.unwrap_err().downcast::<&str>().unwrap(), "inside");
        assert!(stack.0.expose_mut().iter().all(|b| *b == 0));
        stack.run(|| Ok(())).unwrap();
    }

    #[test]
    fn a_call_can_run_inside_another_on_a_stack_of_its_own() {
        let (mut outer, mut inner) = (LockedStack::new().unwrap(), LockedStack::new().unwrap());
        let mut done = 0;
        outer
            .run(|| {
                let _ = inner.run(|| {
                    done += 1;
                    Ok(())
                });
                done += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(done, 2);
        assert!(outer.0.expose_mut().iter().all(|b| *b == 0));
    }

    #[test]
    #[cfg(all(unix, not(miri)))]
    fn signals_wait_until_the_call_is_done() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static SEEN: AtomicUsize = AtomicUsize::new(0);
        extern "C" fn count(_: libc::c_int) {
            SEEN.fetch_add(1, Ordering::SeqCst);
        }
        // SAFETY: the handler only changes an atomic. No other test uses
        // this signal.
        unsafe { libc::signal(libc::SIGUSR2, count as *const () as libc::sighandler_t) };
        let send = || {
            // SAFETY: sends this thread a signal that has a handler.
            unsafe { libc::pthread_kill(libc::pthread_self(), libc::SIGUSR2) };
            SEEN.load(Ordering::SeqCst)
        };
        let mut inside = usize::MAX;
        LockedStack::new()
            .unwrap()
            .run(|| {
                inside = send();
                Ok(())
            })
            .unwrap();
        assert_eq!(inside, 0);
        assert_eq!(SEEN.load(Ordering::SeqCst), 1);
        assert_eq!(send(), 2);
    }

    /// Calls itself until it has used the stack down to `to`.
    #[inline(never)]
    fn descend(to: usize) -> usize {
        let local = std::hint::black_box([1u8; 1024]);
        if local.as_ptr() as usize <= to {
            return local[0].into();
        }
        descend(to) + usize::from(local[1])
    }

    /// Uses this much of a stack.
    fn use_stack(len: usize) {
        let mut stack = LockedStack::new().unwrap();
        let to = stack.0.expose_mut().as_ptr_range().end as usize - len;
        stack
            .run(|| {
                descend(to);
                Ok(())
            })
            .unwrap();
    }

    /// Runs one ignored test in a process of its own.
    #[cfg(not(miri))]
    pub(crate) fn child(test: &str) -> std::process::Output {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([test, "--exact", "--ignored", "--nocapture"])
            .output()
            .unwrap()
    }

    #[test]
    #[cfg(not(miri))]
    fn a_call_that_needs_too_much_stack_ends_the_process() {
        let fits = child("stack::tests::child_uses_half");
        assert!(fits.status.success(), "{fits:?}");
        let overflows = child("stack::tests::child_uses_too_much");
        assert!(!overflows.status.success());
        let said = String::from_utf8_lossy(&overflows.stdout);
        assert!(said.contains("started") && !said.contains("went on"), "{said}");
        println!("the overflow ended it with {:?}", overflows.status);
    }

    #[test]
    #[ignore = "a child of the test above"]
    fn child_uses_half() {
        use_stack(SIZE / 2);
    }

    #[test]
    #[ignore = "a child of the test above"]
    fn child_uses_too_much() {
        println!("started");
        use_stack(SIZE);
        println!("went on");
    }

    #[test]
    #[cfg(windows)]
    fn the_default_quota_is_enough_for_one_call_at_a_time() {
        let out = child("stack::tests::child_has_the_default_quota");
        println!("{}", String::from_utf8_lossy(&out.stdout));
        assert!(out.status.success(), "{out:?}");
    }

    #[test]
    #[cfg(windows)]
    #[ignore = "a child of the test above"]
    fn child_has_the_default_quota() {
        use crate::{Cipher, SealedValue, StreamKey, StreamWriter};
        DEFAULT_QUOTA.store(true, std::sync::atomic::Ordering::SeqCst);

        let page = || ShroudedBytes::new_with_policy(4096, LOCKED, |_| {});
        let pages: Vec<_> = std::iter::from_fn(|| page().ok()).collect();
        println!("the default quota: {} pages of 4 kB", pages.len());
        drop(pages);

        let key = StreamKey::new(Cipher::ChaCha20, b"key").unwrap();
        let file = SealedValue::from_file(&std::sync::Arc::new(key), 0, vec![1, 2, 3]);
        file.reveal().unwrap();
        let text = SealedValue::seal(b"text").unwrap();
        text.reveal_text().unwrap();
        assert!(!text.is_same(&SealedValue::seal(b"next").unwrap()).unwrap());
        text.sha256(b"").unwrap();
        let mut writer = StreamWriter::new(Cipher::ChaCha20).unwrap();
        writer.append(&text).unwrap();
        println!("each operation works in it");
    }

    #[test]
    #[cfg(target_os = "linux")]
    #[cfg(not(miri))]
    fn without_locked_memory_every_call_is_an_error() {
        let out = child("stack::tests::child_may_lock_nothing");
        assert!(out.status.success(), "{out:?}");
    }

    #[test]
    #[cfg(all(target_os = "linux", not(miri)))]
    #[ignore = "a child of the test above"]
    fn child_may_lock_nothing() {
        use crate::{Cipher, SealedValue, StreamKey, StreamWriter};
        let key = std::sync::Arc::new(StreamKey::new(Cipher::ChaCha20, b"key").unwrap());
        let value = SealedValue::from_file(&key, 0, vec![1, 2, 3]);
        let none = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: passes a live local.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &none) }, 0);
        let memory = |e: Option<Error>| assert!(matches!(e, Some(Error::Memory(_))), "{e:?}");
        let needs_more_memory = || {
            memory(StreamKey::new(Cipher::ChaCha20, b"key").err());
            memory(StreamKey::new(Cipher::Salsa20, b"key").err());
            memory(StreamWriter::new(Cipher::ChaCha20).err());
            memory(SealedValue::seal(b"new").err());
            memory(value.reveal().err());
            memory(value.reveal_text().err());
        };
        // There is a stack from before, so these fail for what is new.
        needs_more_memory();
        assert!(value.is_same(&value.clone()).unwrap());
        crate::bench::tests_forget_free_stacks();
        needs_more_memory();
        memory(value.is_same(&value.clone()).err());
        memory(value.sha256(b"").err());
    }
}
