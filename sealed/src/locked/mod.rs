//! The full protection: secrets and the work on them in locked memory. If it
//! cannot have that, it returns an error, or works in ordinary memory for a
//! program that allows it.

mod bench;
// For a call that cannot have a locked stack, if the program allows it. What
// is not used here is for the other targets.
#[allow(dead_code)]
#[path = "../portable.rs"]
mod ordinary;
mod registers;
mod stack;

#[cfg(all(test, not(miri), any(target_os = "linux", target_os = "macos", windows)))]
mod memory_tests;

pub(crate) use bench::{make_room, run_and_wipe};
pub(crate) use stack::MEMORY;

pub(crate) const PROTECTION: crate::Protection = crate::Protection::Locked;

#[cfg(all(test, not(miri)))]
pub(crate) use stack::tests::DEEPEST;
