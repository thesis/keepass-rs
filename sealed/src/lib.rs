//! Secrets that stay encrypted in memory.
//!
//! A [`SealedValue`] is ciphertext in ordinary memory. Its key is in locked
//! memory, and so is all the work that opens it: the cipher's state, the key
//! stream and the plaintext are on a stack that is itself locked, sits
//! between two guard pages, and is wiped before the call returns.
//!
//! ```text
//!   ordinary memory              locked memory
//!
//!   SealedValue  ------------->  StreamKey, one for many values
//!     ciphertext                      |
//!     position                        v
//!                                locked stack: cipher, key stream,
//!                                plaintext. Wiped after each call.
//!                                     |
//!   new ciphertext, a hash,           |
//!   or yes and no  <------------------+-->  revealed value
//! ```
//!
//! That is the full protection. WebAssembly and some other targets get less:
//! see [the platforms](#platforms). [`PROTECTION`] says which one a build
//! has.
//!
//! # What it protects against
//!
//! This is for the full protection.
//!
//! Anything that gets part of the process's ordinary memory: a page written
//! to swap, a bug that leaks a piece of the heap or of a stack, a buffer
//! that is freed and used again. None of those holds a password or a key,
//! not even while a value is being opened.
//!
//! # What it does not protect against
//!
//! * **Someone who can read the whole process.** Root, a debugger, and on
//!   many systems any program of the same user. The key and the ciphertext
//!   are both there.
//! * **Registers the kernel saves.** When it stops a thread, it keeps the
//!   thread's registers in its own memory. No program can wipe those.
//! * **Hibernation.** It writes all of memory to disk, locked or not.
//! * **Pages the kernel moves.** Locked memory is never written to swap, but
//!   the kernel may move it, and the old place keeps its contents until it is
//!   used again. Only the kernel can read it there.
//! * **A crash in the middle of a call.** A core dump leaves out the locked
//!   memory on Linux, and not on macOS or Windows. On every system it has the
//!   registers. A program with secrets should turn core dumps off.
//! * **A forked child.** It gets a copy of the memory without the locks. Do
//!   not use a value in a child that has not called `exec`.
//! * **What the caller does.** The plaintext given to [`SealedValue::seal`]
//!   is the caller's to wipe. [`SealedValue::reveal`] returns locked memory,
//!   but code that reads it runs on the ordinary stack.
//!
//! # What the system's random generator keeps
//!
//! New keys need random bytes, and the generator may keep some of what it
//! gives. On Windows it does: the last 16 bytes of each request stay in
//! ordinary memory until a later one. The likely place is `previousBlock` in
//! `aesCtrDrbg.c` of SymCrypt, the library behind it, which keeps them for a
//! check that FIPS 140-2 asks for.
//!
//! So a key is never what the generator gave. This crate asks for 64 bytes,
//! and the key is their SHA-512 hash, made on the locked stack. The 16 bytes
//! leave 384 bits unknown, and tell nothing about the key. The inner key of a
//! file with ChaCha20 is the whole hash, as long as the one KeePass makes.
//!
//! The generator's own state is in ordinary memory too, where it runs in the
//! process. Someone who reads that at the right moment knows what it gives
//! next. This crate cannot change that.
//!
//! # Ciphertext that someone changes
//!
//! There is no authentication: a value does not notice that its ciphertext
//! was changed. Someone who can write to ordinary memory, but not read
//! locked memory, can
//!
//! * flip bits of a value, and so choose the new value if they know the old
//!   one;
//! * swap two values, so that one entry shows the password of another.
//!
//! A tag on each value would stop the first and not make them safe. The
//! titles and addresses that belong to a value are in the same ordinary
//! memory, and so are the pointers to them. Whoever can write there can make
//! the program send a password to another site without touching it. It would
//! also cost a second pass over every value of a file that is opened. The
//! ciphertext tells them nothing about a value they do not know.
//!
//! A file is another matter. Its contents must be authenticated before they
//! are opened, as KDBX does with an HMAC.
//!
//! # Platforms
//!
//! | | Protection | While a call runs, an interruption |
//! |---|---|---|
//! | Linux, x86-64, ARM64, 32-bit x86 and 32-bit ARM | full | waits: signals are blocked |
//! | macOS, ARM64 | full | waits: signals are blocked |
//! | macOS, x86-64 | full, but no test runs there | waits: signals are blocked |
//! | Windows, x86-64 | full, see [the random generator](#what-the-systems-random-generator-keeps) | puts the registers on the locked stack |
//! | Other Unix systems and Android, x86-64 and ARM64; Android, 32-bit x86 | full, but no test runs there | waits: signals are blocked |
//! | WebAssembly, and all others | encrypted only | |
//!
//! The target decides this when a program is built. Nothing changes it when
//! the program runs.
//!
//! **Encrypted only** means: values are encrypted in memory and opened one at
//! a time. Keys and opened values are in ordinary memory, which can be
//! written to swap, and the work on them is on the ordinary stack. This crate
//! wipes both when it is done. The compiler, the processor or a WebAssembly
//! engine can have copies elsewhere, and those stay.
//!
//! The tests for 32-bit ARM run in QEMU. It has the registers of a real
//! processor and passes the locks on to a real kernel, so they show what the
//! program does. They do not show what a kernel for such a processor does.
//!
//! 32-bit Windows is not in the first group because Windows runs such a
//! program inside a 64-bit one, and can save its registers in that one's
//! ordinary memory.
//!
//! Signals matter because a handler may run on an alternate stack, which is
//! ordinary memory, and the kernel saves every register there first. On
//! macOS the signals for a fault, such as an access to a guard page, cannot
//! wait: the call would hang. A bug in a call can so put the registers in
//! ordinary memory there. Rust's own handler then ends the process. Windows
//! has no signals. It delivers an exception or an asynchronous procedure
//! call on the stack that is in use, which is the locked one here. On macOS
//! a debugger or a crash reporter can be sent the registers by the kernel
//! whatever a program does. That is the reader of a whole process again.
//!
//! Windows lets a process lock little memory: about 200 kB until it asks for
//! more with `SetProcessWorkingSetSize`. This crate does not ask. One call at
//! a time fits.
//!
//! # Errors
//!
//! With the full protection, every call that needs locked memory returns an
//! error if it cannot have it. Nothing falls back to ordinary memory.

// The first list is every target with the full protection. The target alone
// decides: nothing changes it when a program runs, and no feature does. ARM
// on Android is not in it: `corosensei` 0.3.4 takes its Thumb code for ARM
// code, and crashes.
#[cfg_attr(
    any(
        all(
            unix,
            target_pointer_width = "64",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ),
        all(windows, target_arch = "x86_64"),
        all(any(target_os = "linux", target_os = "android"), target_arch = "x86"),
        all(target_os = "linux", target_arch = "arm"),
    ),
    path = "locked/mod.rs"
)]
#[cfg_attr(
    not(any(
        all(
            unix,
            target_pointer_width = "64",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ),
        all(windows, target_arch = "x86_64"),
        all(any(target_os = "linux", target_os = "android"), target_arch = "x86"),
        all(target_os = "linux", target_arch = "arm"),
    )),
    path = "portable.rs"
)]
mod backend;
mod value;

use std::mem::size_of;

pub use shrouded::{ShroudError, ShroudedBytes, ShroudedString};
pub use value::{Cipher, SealedValue, StreamKey, StreamWriter};

/// What keeps a build's secrets out of ordinary memory.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Protection {
    /// Keys and opened values are in locked memory only, and so is all work
    /// on them.
    Locked,
    /// Values are encrypted in memory, and opened one at a time. Keys, opened
    /// values and the work on them are in ordinary memory. This crate wipes
    /// its own when it is done, and promises no more.
    EncryptedOnly,
}

/// The protection that this build has. The target decides it.
///
/// A program that needs the full protection can refuse to build without it.
/// This line is an error where the build has less:
///
/// ```
/// # #[cfg(not(target_arch = "wasm32"))]
/// const _: () = assert!(sealed_values::PROTECTION.is_locked());
/// ```
pub const PROTECTION: Protection = backend::PROTECTION;

impl Protection {
    /// Whether secrets are in locked memory only.
    pub const fn is_locked(self) -> bool {
        matches!(self, Protection::Locked)
    }
}

/// Why a value could not be sealed or opened.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The system refused to lock memory or to protect it. The limit on
    /// locked memory is the usual reason.
    #[error("no locked memory for a secret: {0}")]
    Memory(#[from] ShroudError),
    /// The system gave no random bytes for a key.
    #[error("no random bytes for a key")]
    Random,
    /// The key stream ends before the value does. ChaCha20 has 256 GiB for
    /// each key and nonce.
    #[error("the key stream ends before the value does")]
    StreamEnd,
    /// Every number a value can have was used.
    #[error("no more values can be sealed in this process")]
    NumbersUsedUp,
    /// The value is not UTF-8.
    #[error("the value is not text")]
    NotText,
    /// The signals of this thread could not be blocked.
    #[error("signals could not be blocked")]
    Signals,
}

/// How work on secrets failed, in one byte.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Failed {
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

/// The size of the stack for work on secrets, or of the part of the ordinary
/// stack that is wiped after it. At least four times what any operation uses,
/// which `no_operation_uses_a_quarter_of_its_stack` measures. A build without
/// optimization needs more.
///
/// All of it is wiped after each call, which is most of what a call costs.
const SIZE: usize = if cfg!(miri) {
    // It does not switch to it.
    4 << 10
} else if cfg!(debug_assertions) {
    128 << 10
} else {
    32 << 10
};
