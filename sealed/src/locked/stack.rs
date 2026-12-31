//! A stack in locked memory.

use std::any::Any;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};

use shrouded::{ExposeMut, Policy, ShroudedBytes};
use zeroize::Zeroize;

use super::{ordinary, registers};
use crate::{note_ordinary_memory, Error, Failed, SIZE};

/// How this crate gets memory for a secret: locked and guarded, or an error.
/// Every such request uses this first.
pub(crate) const MEMORY: Policy = Policy::Strict;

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
        Ok(Self(ShroudedBytes::new_with_policy(SIZE, MEMORY, |_| {})?))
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
            switch(memory, || work_and_clear(work, &mut result, &mut panic));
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

/// Runs `work`, then clears the registers that a call may leave anything in.
/// Inlined, so that nothing is done after that but to return.
#[inline(always)]
fn work_and_clear(
    work: impl FnOnce() -> Result<(), Failed>,
    result: &mut Result<(), Failed>,
    panic: &mut Option<Box<dyn Any + Send>>,
) {
    match catch_unwind(AssertUnwindSafe(work)) {
        Ok(done) => *result = done,
        Err(payload) => *panic = Some(payload),
    }
    #[cfg(test)]
    tests::before_the_end();
    #[cfg(test)]
    if tests::LEAVE_REGISTERS.get() {
        return;
    }
    registers::clear();
}

/// Does what [`LockedStack::run`] does on the stack of the caller, which is
/// ordinary memory. The part that `work` used is wiped before this returns.
///
/// Only for a call that was refused a locked stack, in a program that allows
/// this.
pub(super) fn run_on_this_stack(work: impl FnOnce() -> Result<(), Failed>) -> Result<(), Error> {
    let mut result = Ok(());
    let mut panic = None;
    {
        let _signals = BlockedSignals::new()?;
        note_ordinary_memory();
        ordinary::run_and_wipe(|| {
            work_and_clear(work, &mut result, &mut panic);
            Ok(())
        })?;
    }
    if let Some(payload) = panic {
        resume_unwind(payload);
    }
    Ok(result?)
}

/// Calls `work` with the stack pointer at the end of `memory`, which must
/// have a guard page on each side. `work` must not panic.
#[cfg(not(miri))]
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

/// Miri runs no assembly, so it checks everything but the switch.
#[cfg(miri)]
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
    #[cfg(not(miri))]
    use crate::{allow_ordinary_memory, protection, Protection};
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
            ONCE.call_once(crate::backend::memory_tests::system::allow_more_locks);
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
        for (ordinary, before) in [(false, 0), (true, 2)] {
            let mut inside = usize::MAX;
            let work = || {
                inside = send();
                Ok(())
            };
            if ordinary {
                run_on_this_stack(work).unwrap();
            } else {
                LockedStack::new().unwrap().run(work).unwrap();
            }
            assert_eq!(inside, before);
            assert_eq!(SEEN.load(Ordering::SeqCst), before + 1);
            assert_eq!(send(), before + 2);
        }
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

    /// Starts these tests again.
    #[cfg(not(miri))]
    fn this_program() -> std::process::Command {
        let this = std::env::current_exe().unwrap();
        // An emulated program cannot start another without its emulator.
        match std::env::var_os("SEALED_VALUES_EMULATOR") {
            Some(emulator) => {
                let mut command = std::process::Command::new(emulator);
                command.arg(this);
                command
            }
            None => std::process::Command::new(this),
        }
    }

    /// Runs one ignored test in a process of its own.
    #[cfg(not(miri))]
    pub(crate) fn child(test: &str) -> std::process::Output {
        this_program()
            .args([test, "--exact", "--ignored", "--nocapture"])
            .output()
            .unwrap()
    }

    #[test]
    #[cfg(not(miri))]
    fn a_call_that_needs_too_much_stack_ends_the_process() {
        let fits = child("backend::stack::tests::child_uses_half");
        assert!(fits.status.success(), "{fits:?}");
        let overflows = child("backend::stack::tests::child_uses_too_much");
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
        let out = child("backend::stack::tests::child_has_the_default_quota");
        println!("{}", String::from_utf8_lossy(&out.stdout));
        assert!(out.status.success(), "{out:?}");
    }

    #[test]
    #[cfg(windows)]
    #[ignore = "a child of the test above"]
    fn child_has_the_default_quota() {
        use crate::{Cipher, Encoding, FileKeys, NewAttachment, OuterCipher, PayloadWriter};
        use crate::{SealedValue, StreamKey, StreamWriter};
        DEFAULT_QUOTA.store(true, std::sync::atomic::Ordering::SeqCst);

        let page = || ShroudedBytes::new_with_policy(4096, MEMORY, |_| {});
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
        // Each of these has a page.
        drop((file, writer));

        let writer = PayloadWriter::new(&[1; 32], OuterCipher::Aes256, Some(Cipher::ChaCha20)).unwrap();
        let keys = FileKeys::new(writer.seed(), &[1; 32]).unwrap();
        let iv = writer.iv().to_vec();
        let secret = NewAttachment::Sealed(&text);
        // The stack of a build without optimization is four times as large. With
        // the 50 kB that decompression needs it is over the quota, so there this
        // shows only that a file without compression can be read.
        let gzip = !cfg!(debug_assertions);
        let blocks = writer.write(gzip, &[secret], b"<xml/>").unwrap();
        let data = keys.read_blocks(&blocks, &|| true).unwrap();
        let encoding = Encoding {
            cipher: OuterCipher::Aes256,
            iv: &iv,
            gzip,
        };
        keys.read_payload(encoding, &data, &|| true).unwrap();
        println!("each operation works in it, compression: {gzip}");

        // With every page of the quota in use, and no stack to give up.
        crate::backend::make_room();
        let pages: Vec<_> = std::iter::from_fn(|| page().ok()).collect();
        assert!(matches!(text.reveal(), Err(Error::Memory(_))));
        assert_eq!(protection(), Protection::Locked);
        allow_ordinary_memory();
        text.reveal().unwrap();
        assert_eq!(protection(), Protection::EncryptedOnly);
        write_and_read(true).unwrap();
        drop(pages);
    }

    #[test]
    #[cfg(all(target_os = "linux", not(miri)))]
    fn stacks_that_nobody_uses_make_room_for_a_value() {
        let out = child("backend::stack::tests::child_has_stacks_and_little_room");
        assert!(out.status.success(), "{out:?}");
    }

    #[test]
    #[cfg(all(target_os = "linux", not(miri)))]
    #[ignore = "a child of the test above"]
    fn child_has_stacks_and_little_room() {
        let value = crate::SealedValue::seal(&vec![1; 3 * SIZE]).unwrap();
        may_lock(6 * SIZE);
        // With this the call would work without the room too.
        allow_ordinary_memory();
        let together = std::sync::Barrier::new(4);
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    let work = || {
                        together.wait();
                        Ok(())
                    };
                    crate::backend::run_and_wipe(work).unwrap();
                });
            }
        });
        value.reveal().unwrap();
        assert_eq!(protection(), Protection::Locked);
    }

    /// For one file at a time, 128 kB in a build with optimization, and 64 kB
    /// for a file without compression.
    #[test]
    #[cfg(all(target_os = "linux", not(miri)))]
    fn a_file_needs_little_locked_memory() {
        for name in ["child_may_lock_128_kb", "child_may_lock_64_kb"] {
            let out = child(&format!("backend::stack::tests::{name}"));
            assert!(out.status.success(), "{out:?}");
        }
    }

    #[test]
    #[cfg(all(target_os = "linux", not(miri)))]
    #[ignore = "a child of the test above"]
    fn child_may_lock_128_kb() {
        may_lock(4 * SIZE);
        write_and_read(true).unwrap();
    }

    #[test]
    #[cfg(all(target_os = "linux", not(miri)))]
    #[ignore = "a child of the test above"]
    fn child_may_lock_64_kb() {
        may_lock(SIZE + (32 << 10));
        write_and_read(false).unwrap();
        assert!(matches!(write_and_read(true), Err(Error::Memory(_))));
        assert_eq!(protection(), Protection::Locked);

        allow_ordinary_memory();
        write_and_read(false).unwrap();
        assert_eq!(protection(), Protection::Locked, "it did not need less");
        write_and_read(true).unwrap();
        assert_eq!(protection(), Protection::EncryptedOnly);
    }

    /// Limits how much memory this process may lock.
    #[cfg(all(target_os = "linux", not(miri)))]
    fn may_lock(bytes: usize) {
        let limit = libc::rlimit {
            rlim_cur: bytes as libc::rlim_t,
            rlim_max: bytes as libc::rlim_t,
        };
        // SAFETY: passes a live local.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) }, 0);
    }

    /// Writes a file and reads it again.
    #[cfg(not(miri))]
    fn write_and_read(gzip: bool) -> Result<(), Error> {
        use crate::{Cipher, Encoding, FileKeys, NewAttachment, OuterCipher, PayloadWriter, SealedValue};
        let attachment = SealedValue::seal(&[1; 5000])?;
        let writer = PayloadWriter::new(&[1; 32], OuterCipher::Aes256, Some(Cipher::ChaCha20))?;
        let (seed, iv) = (writer.seed().to_vec(), writer.iv().to_vec());
        let blocks = writer.write(gzip, &[NewAttachment::Sealed(&attachment)], b"<xml/>")?;
        let keys = FileKeys::new(&seed, &[1; 32])?;
        let data = keys.read_blocks(&blocks, &|| true)?;
        let encoding = Encoding {
            cipher: OuterCipher::Aes256,
            iv: &iv,
            gzip,
        };
        let payload = keys.read_payload(encoding, &data, &|| true)?;
        assert_eq!(*payload.xml, b"<xml/>");
        assert_eq!(payload.attachments.len(), 1);
        Ok(())
    }

    #[test]
    #[cfg(target_os = "linux")]
    #[cfg(not(miri))]
    fn without_locked_memory_every_call_is_an_error() {
        let out = child("backend::stack::tests::child_may_lock_nothing");
        assert!(out.status.success(), "{out:?}");
    }

    #[test]
    #[cfg(all(target_os = "linux", not(miri)))]
    #[ignore = "a child of the test above"]
    fn child_may_lock_nothing() {
        use crate::{Cipher, Encoding, FileKeys, OuterCipher, PayloadWriter};
        use crate::{SealedValue, StreamKey, StreamWriter};
        use shrouded::Expose;
        let keys = FileKeys::new(b"seed", &[1; 32]).unwrap();
        let encoding = Encoding {
            cipher: OuterCipher::Aes256,
            iv: &[0; 16],
            gzip: true,
        };
        let key = std::sync::Arc::new(StreamKey::new(Cipher::ChaCha20, b"key").unwrap());
        let value = SealedValue::from_file(&key, 0, vec![1, 2, 3]);
        let other = SealedValue::from_file(&key, 3, vec![1, 2, 3]);
        may_lock(0);
        let memory = |e: Option<Error>| assert!(matches!(e, Some(Error::Memory(_))), "{e:?}");
        let needs_more_memory = || {
            memory(StreamKey::new(Cipher::ChaCha20, b"key").err());
            memory(StreamKey::new(Cipher::Salsa20, b"key").err());
            memory(StreamWriter::new(Cipher::ChaCha20).err());
            memory(SealedValue::seal(b"new").err());
            memory(value.reveal().err());
            memory(value.reveal_text().err());
            memory(value.reveal_text_lossy().err());
            memory(FileKeys::new(b"seed", &[1; 32]).err());
            memory(keys.read_blocks(&[0; 36], &|| true).err());
            memory(keys.read_payload(encoding, &[0; 16], &|| true).err());
            memory(PayloadWriter::new(&[1; 32], OuterCipher::Aes256, None).err());
        };
        // There is a stack from before, which is enough for this.
        assert!(!value.is_same(&other).unwrap());
        // These need more, and give up the stack in the hope for it.
        needs_more_memory();
        needs_more_memory();
        memory(value.is_same(&other).err());
        memory(value.sha256(b"").err());
        // This opens nothing.
        assert!(value.is_same(&value.clone()).unwrap());

        // The same limit, and a program that allows ordinary memory.
        assert_eq!(protection(), Protection::Locked);
        allow_ordinary_memory();
        assert_eq!(protection(), Protection::Locked, "nothing used it yet");
        assert!(!value.is_same(&other).unwrap());
        assert_eq!(protection(), Protection::EncryptedOnly);
        value.reveal().unwrap();
        value.reveal_text_lossy().unwrap();
        value.sha256(b"").unwrap();
        let new = SealedValue::seal(b"new").unwrap();
        assert_eq!(new.reveal_text().unwrap().expose(), "new");
        StreamWriter::new(Cipher::Salsa20).unwrap().append(&new).unwrap();
        write_and_read(true).unwrap();
        assert!(!crate::backend::make_room(), "a stack was locked");
    }

    /// Every test of what the crate does, in a process where each request for
    /// locked memory is refused. They must not be able to tell.
    #[test]
    #[cfg(not(miri))]
    fn every_operation_works_in_ordinary_memory() {
        let out = this_program()
            .args(["value::", "keys::", "read::", "write::", "kept::"])
            // It measures the locked stack.
            .args(["--skip", "no_operation_uses_a_third_of_its_stack"])
            .env(crate::refusal::VARIABLE, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{said}");
        let passed = said.lines().filter(|l| l.ends_with("... ok")).count();
        assert!(passed > 20, "{passed} tests ran: {said}");
        println!("{passed} tests passed in ordinary memory");
    }

    /// A machine that can lock memory never uses the other.
    #[test]
    #[cfg(not(miri))]
    fn a_program_that_allows_ordinary_memory_uses_none_without_need() {
        let out = child("backend::stack::tests::child_has_no_need");
        assert!(out.status.success(), "{out:?}");
    }

    #[test]
    #[cfg(not(miri))]
    #[ignore = "a child of the test above"]
    fn child_has_no_need() {
        allow_ordinary_memory();
        write_and_read(true).unwrap();
        assert_eq!(protection(), Protection::Locked);
        assert!(crate::backend::make_room(), "no locked stack was used");
    }

    /// What a call needs of the thread's own stack fits in little.
    #[test]
    #[cfg(not(miri))]
    fn ordinary_work_fits_a_small_thread() {
        let out = child("backend::stack::tests::child_works_on_a_small_thread");
        assert!(out.status.success(), "{out:?}");
    }

    #[test]
    #[cfg(not(miri))]
    #[ignore = "a child of the test above"]
    fn child_works_on_a_small_thread() {
        crate::refusal::turn_on();
        // A quarter of what a thread has by default. 320 kB are enough without
        // optimization and 96 kB with it, on x86-64.
        let thread = std::thread::Builder::new().stack_size(512 << 10);
        let work = || write_and_read(true).unwrap();
        thread.spawn(work).unwrap().join().unwrap();
        assert_eq!(protection(), Protection::EncryptedOnly);
    }

    #[test]
    #[cfg(not(miri))]
    fn a_panic_in_ordinary_memory_goes_on() {
        let out = child("backend::stack::tests::child_panics_in_ordinary_memory");
        assert!(out.status.success(), "{out:?}");
    }

    #[test]
    #[cfg(not(miri))]
    #[ignore = "a child of the test above"]
    fn child_panics_in_ordinary_memory() {
        crate::refusal::turn_on();
        let work = || crate::backend::run_and_wipe(|| panic!("inside"));
        let caught = catch_unwind(work).unwrap_err();
        assert_eq!(*caught.downcast::<&str>().unwrap(), "inside");
        let failed = crate::backend::run_and_wipe(|| Err(Failed::NotText));
        assert!(matches!(failed, Err(Error::NotText)));
    }
}
