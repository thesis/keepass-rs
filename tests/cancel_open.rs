//! Cancellable open with a transformed key (fork addition).
//!
//! Stops the open at every point it consults `proceed`, under each outer
//! cipher and compression, and checks that each run either fails as
//! cancelled or yields the database a plain open yields. Checks that a
//! large database is consulted at least once per megabyte.
#![cfg(feature = "save_kdbx4")]

use std::cell::Cell;

use keepass::config::{CompressionConfig, DatabaseConfig, KdfConfig, OuterCipherConfig};
use keepass::db::{fields, DatabaseOpenError, Value};
use keepass::{Database, DatabaseKey, TransformedKey};

/// Bytes that do not compress.
fn incompressible(len: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

/// A database with entries, history, a protected field and an
/// attachment of `attachment` bytes, saved under `outer` and
/// `compression`, and the transformed key it was saved under.
fn saved(
    outer: OuterCipherConfig,
    compression: CompressionConfig,
    attachment: usize,
) -> (Vec<u8>, TransformedKey) {
    let mut config = DatabaseConfig::default();
    config.outer_cipher_config = outer;
    config.compression_config = compression;
    config.kdf_config = KdfConfig::Aes { rounds: 10 };
    let mut db = Database::with_config(config);
    for n in 0..200 {
        let mut root = db.root_mut();
        let mut entry = root.add_entry();
        entry.edit(|e| {
            e.set_unprotected(fields::TITLE, format!("entry {n}"));
            e.set_protected(fields::PASSWORD, format!("secret {n}"));
        });
        entry.edit_tracking(|e| e.set_unprotected(fields::URL, "https://example.com"));
    }
    db.root_mut()
        .add_entry()
        .add_attachment("blob.bin", Value::protected(incompressible(attachment)));

    let mut bytes = Vec::new();
    let captured = db
        .save_capturing_key(&mut bytes, DatabaseKey::new().with_password("test"))
        .unwrap();
    let (key, _, _) = captured.into_parts();
    (bytes, key)
}

fn open(bytes: &[u8], key: &TransformedKey, proceed: &dyn Fn() -> bool) -> Result<Database, DatabaseOpenError> {
    Database::open_with_transformed_key_cancellable(&mut &bytes[..], key, proceed)
}

#[test]
fn cancels_at_every_consultation_or_opens_the_same_database() {
    let outers = [
        OuterCipherConfig::AES256,
        OuterCipherConfig::Twofish,
        OuterCipherConfig::ChaCha20,
    ];
    for outer in outers {
        for compression in [CompressionConfig::None, CompressionConfig::GZip] {
            let what = format!("{outer:?} {compression:?}");
            let (bytes, key) = saved(outer.clone(), compression, 2 << 20);
            let expected = Database::open_with_transformed_key(&mut &bytes[..], &key).unwrap();

            let calls = Cell::new(0usize);
            let counting = || {
                calls.set(calls.get() + 1);
                true
            };
            assert_eq!(open(&bytes, &key, &counting).unwrap(), expected, "{what}");
            let total = calls.get();
            assert!(total > 5, "{}: {} consultations", what, total);

            for allowed in 0..=total {
                calls.set(0);
                let proceed = || {
                    calls.set(calls.get() + 1);
                    calls.get() <= allowed
                };
                match open(&bytes, &key, &proceed) {
                    Err(DatabaseOpenError::Cancelled) => {
                        assert!(
                            allowed < total,
                            "{}: cancelled with {} of {}",
                            what,
                            allowed,
                            total
                        );
                        // The open stopped at the consultation that said
                        // stop, and asked no more.
                        assert_eq!(calls.get(), allowed + 1, "{what}");
                    }
                    Ok(db) => {
                        assert_eq!(allowed, total, "{what}: opened with {allowed} of {total}");
                        assert_eq!(db, expected, "{what}");
                    }
                    Err(e) => panic!("{}", format!("{what}: {allowed} of {total}: {e}")),
                }
            }
        }
    }
}

#[test]
fn consults_at_least_once_per_megabyte() {
    let (bytes, key) = saved(OuterCipherConfig::AES256, CompressionConfig::GZip, 16 << 20);
    let calls = Cell::new(0usize);
    let counting = || {
        calls.set(calls.get() + 1);
        true
    };
    open(&bytes, &key, &counting).unwrap();

    let megabytes = bytes.len() >> 20;
    assert!(megabytes >= 16, "{}", megabytes);
    // Reading, the block stream, decryption, decompression and the XML
    // each consult once per megabyte they work through; the incompressible
    // attachment passes through the first four.
    assert!(calls.get() >= 4 * megabytes, "{} consultations", calls.get());
}

/// The longest time between two consultations, and where it falls, on a
/// database with a 64 MiB attachment. Not a correctness test. Run in
/// release mode:
/// `cargo test --release --features save_kdbx4 --test cancel_open -- --ignored --nocapture`
#[test]
#[ignore]
fn longest_gap_between_consultations() {
    use std::time::{Duration, Instant};
    for compression in [CompressionConfig::None, CompressionConfig::GZip] {
        let (bytes, key) = saved(OuterCipherConfig::AES256, compression.clone(), 64 << 20);
        let last = Cell::new(Instant::now());
        let calls = Cell::new(0usize);
        let longest = Cell::new((Duration::ZERO, 0usize));
        let measuring = || {
            let now = Instant::now();
            let gap = now - last.get();
            calls.set(calls.get() + 1);
            if gap > longest.get().0 {
                longest.set((gap, calls.get()));
            }
            last.set(now);
            true
        };
        let start = Instant::now();
        let db = open(&bytes, &key, &measuring).unwrap();
        let tail = last.get().elapsed();
        drop(db);
        let (gap, at) = longest.get();
        println!(
            "{:?}, {} MiB: open {:?}, {} consultations, longest gap {:?} before consultation {}, {:?} after the last",
            compression,
            bytes.len() >> 20,
            start.elapsed(),
            calls.get(),
            gap,
            at,
            tail
        );
    }
}

#[test]
fn a_wrong_key_still_fails_as_a_wrong_key() {
    let (bytes, _) = saved(OuterCipherConfig::ChaCha20, CompressionConfig::GZip, 10);
    let bogus = TransformedKey::from_bytes([0x11; 32]).unwrap();
    assert!(matches!(
        open(&bytes, &bogus, &|| true),
        Err(DatabaseOpenError::Key(_))
    ));
}

#[test]
fn a_damaged_block_still_fails_as_damaged() {
    let (mut bytes, key) = saved(OuterCipherConfig::AES256, CompressionConfig::GZip, 1 << 20);
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    assert!(matches!(
        open(&bytes, &key, &|| true),
        Err(DatabaseOpenError::Format(_))
    ));
}
