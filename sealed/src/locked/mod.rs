//! The full protection: secrets and the work on them in locked memory. It
//! returns an error if it cannot have that.

mod bench;
mod registers;
mod stack;

#[cfg(all(test, not(miri), any(target_os = "linux", target_os = "macos", windows)))]
mod memory_tests;

pub(crate) use bench::run_and_wipe;
pub(crate) use stack::MEMORY;

pub(crate) const PROTECTION: crate::Protection = crate::Protection::Locked;

#[cfg(all(test, not(miri)))]
pub(crate) use stack::tests::DEEPEST;
