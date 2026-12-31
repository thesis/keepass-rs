//! Runs each operation a single instruction at a time, and looks at the
//! process's ordinary memory after every one.
//!
//!     trace [OPERATION]
//!
//! The parent makes up the secrets and gives them to a child through a
//! pipe that the child reads into locked memory. It then steps the child
//! through the operation with ptrace. After each instruction it compares
//! all writable memory that is not locked with the step before, so it sees
//! a secret however short its stay. It looks for each 8-byte piece of the
//! key, the key stream, the plaintext, and the state of every ChaCha20
//! round, as they can all give the key or the value away.
//!
//! Each operation runs twice, with different secrets. If both runs take the
//! same steps, and memory holds the same bytes wherever either of them
//! changed it, then nothing that depends on the secret went there, whatever
//! its form. What a call returns may differ, and ciphertext.
//!
//! It ends with an error if any of that fails. It also does if one of the
//! controls shows nothing. Two of them do the same work in ordinary memory.
//! A third writes four bytes there that only the comparison can find.
#![cfg_attr(
    not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86")
    )),
    allow(unused)
)]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86")
))]
#[path = "trace/linux.rs"]
mod linux;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86")
))]
fn main() {
    linux::main()
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86")
)))]
fn main() {
    panic!("there is no tracer for this system");
}
