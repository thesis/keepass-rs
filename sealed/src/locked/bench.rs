//! The locked stacks that calls share.

use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use super::stack::{run_on_this_stack, LockedStack};
use crate::{may_use_ordinary_memory, Error, Failed};

/// The most stacks there are at once. A call that finds them all in use
/// waits, which takes microseconds. So the locked memory in use has a bound,
/// however many threads there are.
const MOST: usize = 4;

static BENCH: Bench = Bench::new();

/// Runs `work` on a locked stack, which is wiped after it. The rules of
/// [`LockedStack::run`] apply.
///
/// If there is none and none can be made, `work` runs on the stack of the
/// caller, for a program that allows it. That is wiped too.
///
/// `work` must not call this again: with every stack in use by such a call,
/// all of them would wait for ever. So this is not public, and no caller's
/// code runs inside.
pub(crate) fn run_and_wipe(work: impl FnOnce() -> Result<(), Failed>) -> Result<(), Error> {
    let make = || {
        #[cfg(test)]
        crate::refusal::refuse()?;
        LockedStack::new()
    };
    BENCH.run(make, work)
}

/// Gives back the locked memory of the stacks that no call is using. Returns
/// whether there was any, so whether it can help to ask for memory again.
pub(crate) fn make_room() -> bool {
    BENCH.drop_free()
}

/// Stacks to work on.
struct Bench {
    stacks: Mutex<Stacks>,
    returned: Condvar,
}

struct Stacks {
    free: Vec<LockedStack>,
    /// How many exist, those in use included.
    made: usize,
}

impl Bench {
    const fn new() -> Self {
        Self {
            stacks: Mutex::new(Stacks {
                free: Vec::new(),
                made: 0,
            }),
            returned: Condvar::new(),
        }
    }

    fn stacks(&self) -> MutexGuard<'_, Stacks> {
        // A panic cannot leave the list half changed.
        self.stacks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn run(
        &self,
        make: impl Fn() -> Result<LockedStack, Error>,
        work: impl FnOnce() -> Result<(), Failed>,
    ) -> Result<(), Error> {
        let mut stack = match self.take(make) {
            Err(Error::Memory(_)) if may_use_ordinary_memory() => return run_on_this_stack(work),
            taken => taken?,
        };
        let result = catch_unwind(AssertUnwindSafe(|| stack.run(work)));
        // `run` has wiped it, after a panic too.
        self.stacks().free.push(stack);
        self.returned.notify_one();
        result.unwrap_or_else(|panic| resume_unwind(panic))
    }

    /// Gives up the stacks that are free. Returns whether there were any.
    fn drop_free(&self) -> bool {
        let mut all = self.stacks();
        let free = std::mem::take(&mut all.free);
        all.made = all.made.saturating_sub(free.len());
        // Those who drop them do not make others wait.
        drop(all);
        !free.is_empty()
    }

    /// A free stack, or a new one, or the next one that is returned. An
    /// error from `make` counts only if there is no other stack to wait for.
    fn take(&self, make: impl Fn() -> Result<LockedStack, Error>) -> Result<LockedStack, Error> {
        let mut all = self.stacks();
        loop {
            if let Some(stack) = all.free.pop() {
                return Ok(stack);
            }
            if all.made < MOST {
                all.made = all.made.saturating_add(1);
                drop(all);
                let made = make();
                if made.is_ok() {
                    return made;
                }
                all = self.stacks();
                all.made = all.made.saturating_sub(1);
                if all.made == 0 {
                    // Others may wait for a stack that now never comes.
                    self.returned.notify_all();
                    return made;
                }
                if !all.free.is_empty() {
                    continue;
                }
            }
            all = self.returned.wait(all).unwrap_or_else(PoisonError::into_inner);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Barrier;
    use std::time::Duration;

    fn refuse() -> Result<LockedStack, Error> {
        Err(Error::Signals)
    }

    #[test]
    fn many_threads_share_a_few_stacks() {
        let bench = Bench::new();
        let (inside, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let (threads, each) = if cfg!(miri) { (6, 2) } else { (32, 200) };
        std::thread::scope(|s| {
            for _ in 0..threads {
                s.spawn(|| {
                    for _ in 0..each {
                        let work = || {
                            let now = inside.fetch_add(1, Ordering::SeqCst) + 1;
                            most.fetch_max(now, Ordering::SeqCst);
                            std::thread::yield_now();
                            inside.fetch_sub(1, Ordering::SeqCst);
                            Ok(())
                        };
                        bench.run(LockedStack::new, work).unwrap();
                    }
                });
            }
        });
        assert!((1..=MOST).contains(&most.into_inner()));
        let all = bench.stacks();
        assert!(all.made <= MOST && all.free.len() == all.made);
    }

    #[test]
    fn a_panic_reaches_the_caller_and_the_stack_goes_back() {
        let bench = Bench::new();
        for _ in 0..2 {
            let work = || bench.run(LockedStack::new, || panic!("inside"));
            let caught = catch_unwind(AssertUnwindSafe(work));
            assert_eq!(*caught.unwrap_err().downcast::<&str>().unwrap(), "inside");
            assert_eq!(bench.stacks().free.len(), 1);
        }
        assert_eq!(bench.stacks().made, 1);
    }

    #[test]
    fn a_call_waits_for_a_stack_when_no_more_can_be_made() {
        let bench = Bench::new();
        let (working, waited) = (Barrier::new(2), AtomicUsize::new(0));
        std::thread::scope(|s| {
            s.spawn(|| {
                let work = || {
                    working.wait();
                    std::thread::sleep(Duration::from_millis(50));
                    waited.store(1, Ordering::SeqCst);
                    Ok(())
                };
                bench.run(LockedStack::new, work).unwrap();
            });
            working.wait();
            let mut before = 0;
            let work = || {
                before = waited.load(Ordering::SeqCst);
                Ok(())
            };
            bench.run(refuse, work).unwrap();
            assert_eq!(before, 1, "it did not wait");
        });
    }

    #[test]
    fn free_stacks_can_be_given_up() {
        let bench = Bench::new();
        assert!(!bench.drop_free());
        let work = || {
            // The one in use stays.
            assert!(!bench.drop_free());
            assert_eq!(bench.stacks().made, 1);
            Ok(())
        };
        bench.run(LockedStack::new, work).unwrap();
        assert!(bench.drop_free());
        assert_eq!(bench.stacks().made, 0);
        bench.run(LockedStack::new, || Ok(())).unwrap();
        assert_eq!(bench.stacks().made, 1);
    }

    #[test]
    fn with_no_stack_at_all_a_refusal_is_an_error() {
        let bench = Bench::new();
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| assert!(matches!(bench.run(refuse, || Ok(())), Err(Error::Signals))));
            }
        });
        assert_eq!(bench.stacks().made, 0);
        bench.run(LockedStack::new, || Ok(())).unwrap();
    }
}
