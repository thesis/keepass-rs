//! Reading the contents of a [`Value`](crate::db::Value).
//!
//! Downstream fork addition; see `FORK.md`.

use std::{fmt, ops::Deref};

use sealed_values::{SealedValue, ShroudedBytes, ShroudedString};
use shrouded::Expose;

pub use sealed_values::Error as ValueError;

/// What a protected value can hold: text for a field, and bytes for an attachment.
///
/// Nothing outside this crate can implement it.
pub trait Secret: private::Sealed {
    /// The contents in locked memory, wiped on drop.
    #[doc(hidden)]
    type Locked;

    #[doc(hidden)]
    fn bytes(&self) -> &[u8];

    #[doc(hidden)]
    fn reveal(value: &SealedValue) -> Result<Self::Locked, ValueError>;

    #[doc(hidden)]
    fn expose(locked: &Self::Locked) -> &Self;
}

mod private {
    pub trait Sealed {}
    impl Sealed for str {}
    impl Sealed for [u8] {}
}

impl Secret for str {
    type Locked = ShroudedString;

    fn bytes(&self) -> &[u8] {
        self.as_bytes()
    }

    // A file can have a value that is not UTF-8.
    fn reveal(value: &SealedValue) -> Result<ShroudedString, ValueError> {
        value.reveal_text_lossy()
    }

    fn expose(locked: &ShroudedString) -> &str {
        locked.expose()
    }
}

impl Secret for [u8] {
    type Locked = ShroudedBytes;

    fn bytes(&self) -> &[u8] {
        self
    }

    fn reveal(value: &SealedValue) -> Result<ShroudedBytes, ValueError> {
        value.reveal()
    }

    fn expose(locked: &ShroudedBytes) -> &[u8] {
        locked.expose()
    }
}

/// The contents of a [`Value`](crate::db::Value), as a `str` or a `[u8]`.
///
/// Those of a protected value are in locked memory of their own, which is wiped when this is dropped.
/// A process can have little of it, so do not keep many of these at once.
///
/// There is no `Display`, so that a secret is not printed by accident.
pub struct Revealed<'a, T: Secret + ?Sized>(Contents<'a, T>);

enum Contents<'a, T: Secret + ?Sized> {
    Plain(&'a T),
    Locked(T::Locked),
}

impl<'a, T: Secret + ?Sized> Revealed<'a, T> {
    pub(super) fn plain(contents: &'a T) -> Self {
        Revealed(Contents::Plain(contents))
    }

    pub(super) fn open(value: &SealedValue) -> Result<Self, ValueError> {
        Ok(Revealed(Contents::Locked(T::reveal(value)?)))
    }
}

impl<T: Secret + ?Sized> Deref for Revealed<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        match &self.0 {
            Contents::Plain(contents) => contents,
            Contents::Locked(contents) => T::expose(contents),
        }
    }
}

impl<T: Secret + ?Sized + fmt::Debug> fmt::Debug for Revealed<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Contents::Plain(contents) => contents.fmt(f),
            Contents::Locked(_) => f.write_str("[REDACTED]"),
        }
    }
}
