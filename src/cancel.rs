//! Cancelling an open part way through.
//!
//! Downstream fork addition; see `FORK.md`. An open that a caller may
//! need to stop, because the reason for it went away while it ran, takes
//! a `proceed` check. The open consults it between bounded pieces of
//! work: at most [`CHUNK`] bytes read, MAC-checked, decrypted,
//! decompressed or handed to the XML parser. Once `proceed` returns
//! false the open stops and fails with
//! [`DatabaseOpenError::Cancelled`](crate::db::DatabaseOpenError::Cancelled).

use std::cell::Cell;
use std::io::{self, BufRead, Read};

use zeroize::{Zeroize, Zeroizing};

/// The most bytes an open works through between two consultations of
/// `proceed`, in each stage.
pub(crate) const CHUNK: usize = 1 << 20;

/// An open's `proceed` check, and whether it has returned false.
pub(crate) struct Cancel<'a> {
    proceed: &'a dyn Fn() -> bool,
    cancelled: Cell<bool>,
}

/// The open was cancelled.
#[derive(Debug)]
pub(crate) struct Cancelled;

const NEVER: &dyn Fn() -> bool = &|| true;

impl<'a> Cancel<'a> {
    pub(crate) fn new(proceed: &'a dyn Fn() -> bool) -> Self {
        Cancel {
            proceed,
            cancelled: Cell::new(false),
        }
    }

    /// A check that never cancels, for the opens that take none.
    pub(crate) fn never() -> Cancel<'static> {
        Cancel::new(NEVER)
    }

    /// Fails once `proceed` returns false, and every time after.
    pub(crate) fn checkpoint(&self) -> Result<(), Cancelled> {
        if self.cancelled.get() || !(self.proceed)() {
            self.cancelled.set(true);
            return Err(Cancelled);
        }
        Ok(())
    }

    /// Whether `proceed` has returned false. A cancel inside the XML
    /// parse reaches the caller wrapped in the parser's own error, so this
    /// is what tells a cancel from a fault.
    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.get()
    }
}

/// Writes zeros over all of `buf`'s allocation, consulting `cancel`
/// before each [`CHUNK`], then frees it. A large buffer takes milliseconds
/// to wipe. On a cancel, `buf` keeps what is left, and its `Zeroizing`
/// wipes it on drop.
pub(crate) fn wipe(buf: &mut Zeroizing<Vec<u8>>, cancel: &Cancel<'_>) -> Result<(), Cancelled> {
    let capacity = buf.capacity();
    buf.resize(capacity, 0);
    for piece in buf.chunks_mut(CHUNK) {
        cancel.checkpoint()?;
        piece.zeroize();
    }
    // Wiped already: freed as a plain vector, so `Zeroizing` does not wipe
    // it a second time.
    drop(std::mem::take(&mut **buf));
    Ok(())
}

/// A reader over a byte slice that hands out at most [`CHUNK`] bytes
/// between consultations of a [`Cancel`], and fails with an I/O error once
/// it says stop. The XML parse reads through it.
pub(crate) struct CancellableSlice<'s, 'c> {
    rest: &'s [u8],
    /// Bytes left before the next consultation.
    budget: usize,
    cancel: &'c Cancel<'c>,
}

impl<'s, 'c> CancellableSlice<'s, 'c> {
    pub(crate) fn new(data: &'s [u8], cancel: &'c Cancel<'c>) -> Self {
        CancellableSlice {
            rest: data,
            budget: 0,
            cancel,
        }
    }
}

impl BufRead for CancellableSlice<'_, '_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.budget == 0 && !self.rest.is_empty() {
            self.cancel
                .checkpoint()
                .map_err(|Cancelled| io::Error::other("open cancelled"))?;
            self.budget = CHUNK;
        }
        let len = self.rest.len().min(self.budget);
        Ok(self.rest.get(..len).unwrap_or_default())
    }

    fn consume(&mut self, amount: usize) {
        let amount = amount.min(self.budget).min(self.rest.len());
        self.rest = self.rest.get(amount..).unwrap_or_default();
        self.budget -= amount;
    }
}

impl Read for CancellableSlice<'_, '_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let available = self.fill_buf()?;
        let n = available.len().min(out.len());
        if let (Some(to), Some(from)) = (out.get_mut(..n), available.get(..n)) {
            to.copy_from_slice(from);
        }
        self.consume(n);
        Ok(n)
    }
}
