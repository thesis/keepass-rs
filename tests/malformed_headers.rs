//! Malformed headers must give an error, never a panic.
//!
//! Every input here is rejected before a key is needed, so anyone who can hand a
//! file to the parser can reach these paths.
#![allow(clippy::expect_used, clippy::indexing_slicing)]

use keepass::error::{
    DatabaseFormatError, DatabaseOpenError, Kdbx3OpenError, Kdbx3OuterHeaderError, Kdbx4OpenError,
    Kdbx4OuterHeaderError,
};
use std::convert::TryInto;

use keepass::{Database, DatabaseKey};

mod common;

/// The 12-byte version header of a KDBX 4.1 file.
const KDBX4_VERSION: [u8; 12] = [
    0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 0x01, 0x00, 0x04, 0x00,
];

/// Any key: these files are refused before a key is used.
fn key() -> DatabaseKey {
    DatabaseKey::new().with_password(&common::new_password())
}

/// A KDBX4 file that holds only an outer header made of `entries`.
fn kdbx4(entries: &[(u8, &[u8])]) -> Vec<u8> {
    let mut file = KDBX4_VERSION.to_vec();
    for (entry_type, entry) in entries {
        file.push(*entry_type);
        file.extend_from_slice(&(entry.len() as u32).to_le_bytes());
        file.extend_from_slice(entry);
    }
    file
}

fn outer_header_error(file: &[u8]) -> Kdbx4OuterHeaderError {
    match Database::parse(file, key()) {
        Err(DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::OuterHeader(e)))) => e,
        other => panic!("expected an outer header error, got {:?}", other),
    }
}

/// A variant dictionary holding one entry of type `value_type`.
fn variant_dictionary(value_type: u8, key: &[u8], value: &[u8]) -> Vec<u8> {
    let mut vd = vec![0x00, 0x01, value_type];
    vd.extend_from_slice(&(key.len() as u32).to_le_bytes());
    vd.extend_from_slice(key);
    vd.extend_from_slice(&(value.len() as u32).to_le_bytes());
    vd.extend_from_slice(value);
    vd.push(0x00);
    vd
}

#[test]
fn short_compression_id() {
    for len in 0..4 {
        let file = kdbx4(&[(3, &[0u8; 4][..len])]);
        assert!(matches!(
            outer_header_error(&file),
            Kdbx4OuterHeaderError::UnexpectedEof
        ));
    }
}

#[test]
fn outer_header_entry_longer_than_the_file() {
    let mut file = KDBX4_VERSION.to_vec();
    file.push(1);
    file.extend_from_slice(&u32::MAX.to_le_bytes());
    file.extend_from_slice(&[0u8; 16]);

    assert!(matches!(
        outer_header_error(&file),
        Kdbx4OuterHeaderError::UnexpectedEof
    ));
}

#[test]
fn short_numbers_in_kdf_parameters() {
    // type ids of u32, u64, i32 and i64 values
    for value_type in [0x04, 0x05, 0x0c, 0x0d] {
        let vd = variant_dictionary(value_type, b"R", &[0x01, 0x02]);
        let file = kdbx4(&[(11, &vd)]);
        assert!(
            matches!(
                outer_header_error(&file),
                Kdbx4OuterHeaderError::ParseKdfConfig(_)
            ),
            "value type {:#x}",
            value_type
        );
    }
}

#[test]
fn short_numbers_in_public_custom_data() {
    for value_type in [0x04, 0x05, 0x0c, 0x0d] {
        let vd = variant_dictionary(value_type, b"plugin", &[]);
        let file = kdbx4(&[(12, &vd)]);
        assert!(
            matches!(
                outer_header_error(&file),
                Kdbx4OuterHeaderError::ParseCustomData(_)
            ),
            "value type {:#x}",
            value_type
        );
    }
}

#[test]
fn variant_dictionary_lengths_longer_than_the_entry() {
    let mut long_key = vec![0x00, 0x01, 0x04];
    long_key.extend_from_slice(&u32::MAX.to_le_bytes());
    long_key.extend_from_slice(&[0u8; 16]);

    let mut long_value = vec![0x00, 0x01, 0x42, 0x01, 0x00, 0x00, 0x00, b'S'];
    long_value.extend_from_slice(&u32::MAX.to_le_bytes());
    long_value.extend_from_slice(&[0u8; 16]);

    for vd in [long_key, long_value] {
        let file = kdbx4(&[(11, &vd)]);
        assert!(matches!(
            outer_header_error(&file),
            Kdbx4OuterHeaderError::ParseKdfConfig(_)
        ));
    }
}

/// The 12-byte version header of a KDBX 3.1 file.
const KDBX3_VERSION: [u8; 12] = [
    0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 0x01, 0x00, 0x03, 0x00,
];

#[test]
fn short_numbers_in_kdbx3_header() {
    // compression id, transform rounds, inner random stream id
    for entry_type in [3, 6, 10] {
        let mut file = KDBX3_VERSION.to_vec();
        file.extend_from_slice(&[entry_type, 0x02, 0x00, 0x01, 0x02]);

        let res = Database::parse(&file, key());
        assert!(
            matches!(
                res,
                Err(DatabaseOpenError::Format(DatabaseFormatError::Kdbx3(
                    Kdbx3OpenError::OuterHeader(Kdbx3OuterHeaderError::UnexpectedEof)
                )))
            ),
            "entry type {}: {:?}",
            entry_type,
            res
        );
    }
}

/// Where the outer header of a well-formed KDBX4 file ends.
fn kdbx4_header_end(file: &[u8]) -> usize {
    let mut pos = KDBX4_VERSION.len();
    loop {
        let entry_type = file[pos];
        let len = u32::from_le_bytes(file[pos + 1..pos + 5].try_into().expect("4 bytes")) as usize;
        pos += 5 + len;
        if entry_type == 0 {
            return pos;
        }
    }
}

/// Opens `file` and reports whether that panicked. Errors are fine.
fn open_panics(file: &[u8], key: &DatabaseKey) -> bool {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = Database::parse(file, key.clone());
    }))
    .is_err()
}

/// Truncates a valid file at every length, and changes single bytes of its header, its header
/// hash and its header HMAC, then opens each with the right password.
///
/// The header is parsed in full before its hash is checked, so a changed header reaches every
/// branch of the parser. Leaving the hash stale keeps a changed KDF parameter from running a
/// KDF of unbounded cost.
#[test]
fn truncated_and_mutated_headers_do_not_panic() {
    let file = std::fs::read("tests/resources/test_db_kdbx41_features.kdbx").expect("read fixture");
    let key = common::fixture_key("test_db_kdbx41_features.kdbx");
    assert!(Database::parse(&file, key.clone()).is_ok());

    let mut panics = Vec::new();

    for len in 0..file.len() {
        if open_panics(&file[..len], &key) {
            panics.push(format!("prefix of {} bytes", len));
        }
    }

    // Entry and value type ids, small lengths, and the bytes either side of a sign or width.
    let values = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x07, 0x08, 0x0b, 0x0c, 0x0d, 0x18, 0x42, 0x7f, 0x80, 0xff,
    ];
    let header_region = kdbx4_header_end(&file) + 64;
    for pos in 0..header_region {
        for value in values {
            if file[pos] == value {
                continue;
            }
            let mut mutated = file.clone();
            mutated[pos] = value;
            if open_panics(&mutated, &key) {
                panics.push(format!("byte {} set to {:#04x}", pos, value));
            }
        }
    }

    assert!(panics.is_empty(), "opening panicked for: {:?}", panics);
}
