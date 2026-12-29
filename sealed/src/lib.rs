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
//! # What it protects against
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
//! | | Works | While a call runs, an interruption |
//! |---|---|---|
//! | Linux, x86-64 and ARM64 | yes | waits: signals are blocked |
//! | macOS, ARM64 | yes | waits: signals are blocked |
//! | macOS, x86-64 | yes, but no test runs there | waits: signals are blocked |
//! | Windows, x86-64 | yes, see [the random generator](#what-the-systems-random-generator-keeps) | puts the registers on the locked stack |
//! | WebAssembly and all others | builds; each call returns an error | |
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
//! Every call that needs locked memory returns an error if it cannot have
//! it. Nothing falls back to ordinary memory.

mod bench;
mod registers;
mod stack;
mod value;

#[cfg(all(test, not(miri), any(target_os = "linux", target_os = "macos", windows)))]
mod memory_tests;

pub use shrouded::{ShroudError, ShroudedBytes, ShroudedString};
pub use value::{Cipher, SealedValue, StreamKey, StreamWriter};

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
