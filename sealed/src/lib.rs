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
//! has. A program can also choose less, for when the system refuses to lock
//! memory: see [`allow_ordinary_memory`].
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
//! The target decides this when a program is built. When the program runs, it
//! gets less only if it called [`allow_ordinary_memory`] and the system then
//! refused to lock memory. [`protection`] says if that happened.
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
//! # Files
//!
//! [`FileKeys`] has the keys of a KDBX4 file. It checks and reads one:
//!
//! ```text
//!   file --> check_header --> read_blocks --> read_payload --> Payload
//!                             checks MACs     decrypts,         XML,
//!                                             decompresses      attachments,
//!                                                               StreamKey
//! ```
//!
//! [`PayloadWriter`] makes the keys of a new file, and writes it. In both
//! directions the inner key and the attachments that a file marks as
//! protected go from one encryption to the other in locked memory. The XML
//! comes out as it is: its protected values are still encrypted under the
//! inner key. The other parts of the XML, such as titles, are not secrets to
//! this crate.
//!
//! A protected attachment is not compressed in a new file, because the
//! compressor would need about 300 kB of locked memory.
//!
//! # How much locked memory it needs
//!
//! Built with optimization, a call uses a stack of 32 kB, and up to four are
//! kept for the next calls. If memory is refused, those that are free are
//! given up first. To read a compressed file takes about 60 kB more, for its
//! keys and for the last 32 kB of what was decompressed, which the
//! decompressor refers to. So 128 kB are enough for one file at a time.
//!
//! 64 kB is the limit for a process on Linux before 5.16, and in some
//! containers. That is enough to write a file, and to read one that is not
//! compressed. Reading a compressed file returns [`Error::Memory`], or takes
//! ordinary memory after [`allow_ordinary_memory`]. `ulimit -l` shows the
//! limit.
//!
//! # Errors
//!
//! With the full protection, every call that needs locked memory returns an
//! error if it cannot have it. Nothing takes ordinary memory in its place,
//! unless the program called [`allow_ordinary_memory`].

// The first list is every target with the full protection. No feature changes
// it. `allow_ordinary_memory` does not either: it is about single calls. ARM on
// Android is not in it: `corosensei` 0.3.4 takes its Thumb code for ARM code,
// and crashes.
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
mod kept;
mod keys;
mod read;
mod value;
mod write;

use std::mem::size_of;
use std::sync::atomic::{AtomicBool, Ordering};

pub use keys::FileKeys;
pub use read::{Attachment, Encoding, OuterCipher, Payload};
pub use shrouded::{Policy, ShroudError, ShroudedBytes, ShroudedString};
pub use value::{Cipher, SealedValue, StreamKey, StreamWriter};
pub use write::{NewAttachment, PayloadWriter};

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

/// The best protection that this build has. The target decides it.
/// [`protection`] says if the process had less at times.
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
    #[error("cannot lock memory for a secret, check the limit (ulimit -l): {0}")]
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
    /// The caller said to stop.
    #[error("cancelled")]
    Cancelled,
    /// The blocks of a file end in the middle of one.
    #[error("the file ends in the middle of a block")]
    Truncated,
    /// The block with this number was changed, or is not from this file.
    #[error("block {0} does not match its MAC")]
    BlockMac(u64),
    /// The file's cipher takes an IV of another length.
    #[error("the IV has the wrong length")]
    Iv,
    /// The last block of the contents does not end as it should.
    #[error("the encrypted data does not end as it should")]
    Padding,
    /// The contents are not a whole gzip stream.
    #[error("the compressed data is corrupt")]
    Gzip,
    /// The inner header is not whole, or has a field that is not known.
    #[error("the inner header is corrupt")]
    InnerHeader,
    /// The protected values are encrypted with a cipher that is not known.
    #[error("unknown inner cipher {0}")]
    InnerCipher(u32),
    /// The format has 32 bits for a length.
    #[error("an attachment is too long for the file")]
    TooLong,
}

/// Whether a call may use ordinary memory when it cannot have locked memory.
static ALLOWED: AtomicBool = AtomicBool::new(false);
/// Whether one did.
static USED: AtomicBool = AtomicBool::new(false);

/// From now on, a call for which the system refuses to lock memory uses
/// ordinary memory, and returns no [`Error::Memory`] for the refusal.
///
/// Without this call, such a refusal is always an error. So call it once at
/// the start of a program that has to work where little memory can be locked,
/// and only there: it is for the whole process, and nothing takes it back. A
/// library should leave it to the program.
///
/// It changes nothing for a call that can lock memory. This crate first gives
/// up the locked stacks that nobody uses, and asks the system again. If that
/// is refused too, the call gets the protection of
/// [`EncryptedOnly`](Protection::EncryptedOnly), for as much of its memory as
/// was refused:
///
/// * A key or an opened value can be written to swap or be in a core dump. It
///   is still wiped when it is dropped.
/// * The work runs on the stack of the thread that called. The part it used,
///   and the registers, are wiped before the call returns. This takes up to
///   100 kB of that stack, or 320 kB in a build without optimization.
///
/// [`protection`] says if this happened.
pub fn allow_ordinary_memory() {
    ALLOWED.store(true, Ordering::Relaxed);
}

/// The least protection that a secret of this process has had so far.
///
/// It starts as [`PROTECTION`]. It becomes
/// [`EncryptedOnly`](Protection::EncryptedOnly) when a call first uses
/// ordinary memory, which only happens after [`allow_ordinary_memory`]. It
/// never changes back, not even when that memory is wiped and free again.
///
/// The change can come at any time, in any call that needs memory for a
/// secret. A program can run for hours before it: one more opened value, or
/// other locked memory of the process, can be what goes over the limit. So to
/// warn a user, do not ask once at the start. Ask after each piece of work,
/// such as opening or saving a file, and warn the first time. Asking costs
/// next to nothing.
pub fn protection() -> Protection {
    if USED.load(Ordering::Relaxed) {
        Protection::EncryptedOnly
    } else {
        PROTECTION
    }
}

/// Whether to use ordinary memory for a call that was refused locked memory.
fn may_use_ordinary_memory() -> bool {
    #[cfg(test)]
    if refusal::is_on() {
        return true;
    }
    ALLOWED.load(Ordering::Relaxed)
}

/// Notes that ordinary memory is about to hold a secret.
fn note_ordinary_memory() {
    USED.store(true, Ordering::Relaxed);
}

/// Memory for a secret of the caller's own, by the rules of this crate.
///
/// `new` makes it with the policy it is given, and must not put the secret in
/// yet. It is called again if it fails: after this crate has given up the
/// locked stacks that nobody uses, and then, after [`allow_ordinary_memory`],
/// with a policy that allows ordinary memory.
///
/// ```
/// use sealed_values::{secret_memory, ShroudedBytes};
///
/// let empty = secret_memory(|policy| ShroudedBytes::new_with_policy(32, policy, |_| {}))?;
/// # Ok::<(), sealed_values::ShroudError>(())
/// ```
pub fn secret_memory<T>(new: impl Fn(Policy) -> Result<T, ShroudError>) -> Result<T, ShroudError> {
    let ask = || {
        #[cfg(test)]
        refusal::refuse()?;
        new(backend::MEMORY)
    };
    let asked = match ask() {
        Err(_) if backend::make_room() => ask(),
        first => first,
    };
    if asked.is_ok() || !may_use_ordinary_memory() {
        return asked;
    }
    #[cfg(not(test))]
    let policy = Policy::BestEffort;
    #[cfg(test)]
    let policy = refusal::policy();
    let made = new(policy)?;
    note_ordinary_memory();
    Ok(made)
}

/// How work on secrets failed, in one byte.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Failed {
    StreamEnd,
    Random,
    NotText,
    Padding,
    Gzip,
    InnerHeader,
}

const _: () = assert!(size_of::<Result<(), Failed>>() == 1);

impl From<Failed> for Error {
    fn from(failed: Failed) -> Self {
        match failed {
            Failed::StreamEnd => Error::StreamEnd,
            Failed::Random => Error::Random,
            Failed::NotText => Error::NotText,
            Failed::Padding => Error::Padding,
            Failed::Gzip => Error::Gzip,
            Failed::InnerHeader => Error::InnerHeader,
        }
    }
}

/// The size of the stack for work on secrets, or of the part of the ordinary
/// stack that is wiped after it. At least three times what any operation uses,
/// which `no_operation_uses_a_third_of_its_stack` measures. A build without
/// optimization needs more.
///
/// The most is what AES-256 takes to decrypt with AVX-512. The highest seen is
/// 10,184 bytes, on Windows with a Xeon Platinum 8573C. The cipher does 64
/// blocks at a time there, and copies all of them more than once. Without
/// AVX-512 the most is about 5 kB on Windows, and 3 kB on Linux.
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

/// Lets a process of tests refuse all locked memory to the crate and not to
/// the test, on every system.
#[cfg(test)]
mod refusal {
    use super::{Policy, ShroudError};
    use std::sync::atomic::{AtomicBool, Ordering};

    static ON: AtomicBool = AtomicBool::new(false);

    /// A process that starts with this variable has it on from the start.
    pub(crate) const VARIABLE: &str = "SEALED_VALUES_REFUSE_LOCKS";

    #[cfg(not(any(miri, target_arch = "wasm32")))]
    pub(crate) fn turn_on() {
        ON.store(true, Ordering::Relaxed);
    }

    pub(crate) fn is_on() -> bool {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            if std::env::var_os(VARIABLE).is_some() {
                ON.store(true, Ordering::Relaxed);
            }
        });
        ON.load(Ordering::Relaxed)
    }

    pub(crate) fn refuse() -> Result<(), ShroudError> {
        if is_on() {
            return Err(ShroudError::LockFailed("a test refused it".to_owned()));
        }
        Ok(())
    }

    /// The system would lock the memory, so then this does not ask it.
    pub(crate) fn policy() -> Policy {
        if is_on() {
            Policy::Disabled
        } else {
            Policy::BestEffort
        }
    }
}
