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
#[cfg(not(test))]
pub(crate) const CHUNK: usize = 1 << 20;

/// The crate's unit tests use a small step, so that a small database
/// spans several steps of every stage and an instrumented run stays fast.
#[cfg(test)]
pub(crate) const CHUNK: usize = 4 << 10;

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

#[cfg(all(test, feature = "save_kdbx4"))]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::config::{CompressionConfig, DatabaseConfig, KdfConfig, OuterCipherConfig};
    use crate::db::{fields, Database, DatabaseOpenError, Value};
    use crate::{DatabaseKey, TransformedKey};

    /// A database whose file spans several [`CHUNK`]s in every stage of
    /// the open: entries with history and protected fields, and an
    /// attachment of bytes that do not compress.
    fn saved(outer: OuterCipherConfig, compression: CompressionConfig) -> (Vec<u8>, TransformedKey) {
        let config = DatabaseConfig {
            outer_cipher_config: outer,
            compression_config: compression,
            kdf_config: KdfConfig::Aes { rounds: 10 },
            ..Default::default()
        };
        let mut db = Database::with_config(config);
        for n in 0..10 {
            let mut root = db.root_mut();
            let mut entry = root.add_entry();
            entry.edit(|e| {
                e.set_unprotected(fields::TITLE, format!("entry {}", n));
                e.protect(fields::PASSWORD, format!("secret {}", n)).unwrap();
                // Enough text for the XML to span several steps too.
                e.set_unprotected(fields::NOTES, "note ".repeat(100));
            });
            entry.edit_tracking(|e| e.set_unprotected(fields::URL, "https://example.com"));
        }
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let attachment: Vec<u8> = (0..3 * CHUNK)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect();
        db.root_mut()
            .add_entry()
            .add_attachment("blob.bin", Value::seal(attachment).unwrap());

        let mut bytes = Vec::new();
        let captured = db
            .save_capturing_key(
                &mut bytes,
                DatabaseKey::new().with_password(&crate::test_credentials::new_password()),
            )
            .unwrap();
        let (key, _, _) = captured.into_parts();
        (bytes, key)
    }

    /// Stops the open at every consultation in turn, under each outer
    /// cipher and compression. Every run either fails as cancelled, after
    /// exactly the consultation that said stop, or opens the database a
    /// plain open gives. With the small test step, that covers the first,
    /// middle and last consultation of every stage.
    #[test]
    fn cancels_at_every_consultation_or_opens_the_same_database() {
        let outers = [
            OuterCipherConfig::AES256,
            OuterCipherConfig::Twofish,
            OuterCipherConfig::ChaCha20,
        ];
        for outer in outers {
            for compression in [CompressionConfig::None, CompressionConfig::GZip] {
                let what = format!("{:?} {:?}", outer, compression);
                let (bytes, key) = saved(outer.clone(), compression);
                let expected = Database::open_with_transformed_key(&mut &bytes[..], &key).unwrap();
                let open = |proceed: &dyn Fn() -> bool| {
                    Database::open_with_transformed_key_cancellable(&mut &bytes[..], &key, proceed)
                };

                let calls = Cell::new(0usize);
                let counting = || {
                    calls.set(calls.get() + 1);
                    true
                };
                assert_eq!(open(&counting).unwrap(), expected, "{}", what);
                let total = calls.get();
                // The XML and the wipe take several steps each. What is before them takes a
                // megabyte at a time, and `tests/cancel_open.rs` covers its steps.
                assert!(total > 20, "{}: {} consultations", what, total);

                for allowed in 0..=total {
                    calls.set(0);
                    let proceed = || {
                        calls.set(calls.get() + 1);
                        calls.get() <= allowed
                    };
                    match open(&proceed) {
                        Err(DatabaseOpenError::Cancelled) => {
                            assert!(
                                allowed < total,
                                "{}: cancelled with {} of {}",
                                what,
                                allowed,
                                total
                            );
                            assert_eq!(calls.get(), allowed + 1, "{}", what);
                        }
                        Ok(db) => {
                            assert_eq!(allowed, total, "{}: opened with {} of {}", what, allowed, total);
                            assert_eq!(db, expected, "{}", what);
                        }
                        Err(e) => panic!("{}: {} of {}: {}", what, allowed, total, e),
                    }
                }
            }
        }
    }
}
