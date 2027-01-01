//! Checks that opening a database leaves no copy of its secrets in freed memory.
#![cfg(all(feature = "sealed", feature = "save_kdbx4"))]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::{Cell, RefCell},
    hint::black_box,
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use chacha20::{
    cipher::{KeyIvInit, StreamCipher},
    ChaCha20,
};
use keepass::{
    config::{CompressionConfig, DatabaseConfig, InnerCipherConfig, KdfConfig, OuterCipherConfig},
    db::fields,
    Database, DatabaseKey, TransformedKey,
};
use sha2::{Digest, Sha512};

mod common;
use common::taken_apart::{inner_stream_key, Sealed};

thread_local! {
    static RECORDING: Cell<bool> = const { Cell::new(false) };
    static FREED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Records the content of each block the recording thread frees. A block that grows counts as freed,
/// since its old content can stay behind.
struct Recorder;

#[global_allocator]
static RECORDER: Recorder = Recorder;

unsafe impl GlobalAlloc for Recorder {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // Zeroed, so that every byte `dealloc` reads is initialized.
        System.alloc_zeroed(layout)
    }

    // `realloc` keeps its default, which allocates, copies and then calls `dealloc`.

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // Off while the record itself grows.
        if RECORDING.replace(false) {
            let content = std::slice::from_raw_parts(block, layout.size());
            FREED.with_borrow_mut(|freed| freed.extend_from_slice(content));
            RECORDING.set(true);
        }
        System.dealloc(block, layout)
    }
}

/// The content of every block that `work` frees.
fn freed_by(work: impl FnOnce()) -> Vec<u8> {
    RECORDING.set(true);
    work();
    RECORDING.set(false);
    FREED.take()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

/// Opens `file` in each way there is, and returns what that frees. The database is dropped too, so
/// this covers the memory it still held after the open.
fn freed_by_opens(
    file: &[u8],
    key: &DatabaseKey,
    transformed: &TransformedKey,
) -> [(&'static str, Vec<u8>); 2] {
    let open = Database::open_with_transformed_key_cancellable;
    [
        (
            "open",
            freed_by(|| drop(Database::open(&mut &file[..], key.clone()).unwrap())),
        ),
        (
            "cancellable open",
            freed_by(|| drop(open(&mut &file[..], transformed, &|| true).unwrap())),
        ),
    ]
}

fn database(inner: InnerCipherConfig, compression: CompressionConfig) -> Database {
    let mut config = DatabaseConfig::default();
    config.outer_cipher_config = OuterCipherConfig::ChaCha20;
    config.inner_cipher_config = inner;
    config.compression_config = compression;
    config.kdf_config = KdfConfig::Aes { rounds: 10 };
    Database::with_config(config)
}

fn new_key() -> DatabaseKey {
    let password: String = (0..4).map(|_| rand::random::<char>()).collect();
    DatabaseKey::new().with_password(&password)
}

fn save(db: &Database, key: &DatabaseKey) -> (Vec<u8>, TransformedKey) {
    let mut file = Vec::new();
    let captured = db.save_capturing_key(&mut file, key.clone()).unwrap();
    (file, captured.into_parts().0)
}

/// What the protected values start with.
const CANARY: &str = "canary-protected-value";

fn assert_no_canary(freed: &[u8], what: &str) {
    assert!(!contains(freed, CANARY.as_bytes()), "{}", what);
    // Whatever follows the canary, its Base64 form starts with this.
    let base64 = STANDARD.encode(&CANARY[..21]);
    assert!(!contains(freed, base64.as_bytes()), "{}, Base64", what);
}

#[test]
fn recorder_sees_freed_and_grown_blocks() {
    assert!(contains(
        &freed_by(|| drop(black_box(CANARY.to_string()))),
        CANARY.as_bytes()
    ));

    let mut kept = black_box(CANARY.to_string());
    kept.shrink_to_fit();
    let freed = freed_by(|| kept.push('!'));
    black_box(kept);
    assert!(contains(&freed, CANARY.as_bytes()));
}

#[test]
fn opening_leaves_no_copy_of_a_protected_value() {
    for inner in [InnerCipherConfig::ChaCha20, InnerCipherConfig::Salsa20] {
        for compression in [CompressionConfig::None, CompressionConfig::GZip] {
            let mut db = database(inner.clone(), compression);
            for n in 0..20 {
                let mut root = db.root_mut();
                let mut entry = root.add_entry();
                entry.edit(|e| e.protect(fields::PASSWORD, format!("{}{}", CANARY, n)).unwrap());
                entry.edit_tracking(|e| e.protect(fields::PASSWORD, format!("{} {}", CANARY, n)).unwrap());
                entry.edit(|e| e.protect("Custom", format!("{}-{}", CANARY, n)).unwrap());
            }
            let key = new_key();
            let (file, transformed) = save(&db, &key);
            assert!(Database::open(&mut &file[..], key.clone()).unwrap() == db);

            for (open, freed) in freed_by_opens(&file, &key, &transformed) {
                assert_no_canary(&freed, &format!("{}, {:?}", open, inner));
            }
        }
    }
}

/// The document that serde reads has a token in place of the password, and the token is longer.
#[test]
fn cancellable_open_leaves_no_copy_of_the_document() {
    let mut db = database(InnerCipherConfig::ChaCha20, CompressionConfig::None);
    db.root_mut().add_entry().edit(|e| {
        e.protect(fields::PASSWORD, "p".repeat(23)).unwrap();
        e.set_unprotected(fields::NOTES, "note ".repeat(1520));
    });
    let key = new_key();
    let (file, transformed) = save(&db, &key);
    let (_, payload) = Sealed::open(&file, &transformed);

    // The XML reader takes one tag or text at a time, so only a copy of the document has this.
    let markup = b"</Key><Value";
    assert!(contains(&payload, markup));
    let [_, (open, freed)] = freed_by_opens(&file, &key, &transformed);
    assert!(!contains(&freed, markup), "{}", open);
}

#[test]
fn opening_leaves_no_copy_of_the_inner_stream_key() {
    for inner in [InnerCipherConfig::ChaCha20, InnerCipherConfig::Salsa20] {
        let mut db = database(inner.clone(), CompressionConfig::None);
        db.root_mut()
            .add_entry()
            .edit(|e| e.protect(fields::PASSWORD, CANARY).unwrap());
        let key = new_key();
        let (file, transformed) = save(&db, &key);
        let (_, payload) = Sealed::open(&file, &transformed);
        for (open, freed) in freed_by_opens(&file, &key, &transformed) {
            assert!(
                !contains(&freed, inner_stream_key(&payload)),
                "{}, {:?}",
                open,
                inner
            );
        }
    }
}

/// An attachment in `Meta/Binaries`, where a KDBX3 file has them.
#[test]
fn opening_leaves_no_copy_of_a_protected_xml_attachment() {
    let mut db = database(InnerCipherConfig::ChaCha20, CompressionConfig::None);
    db.root_mut().add_entry();
    let key = new_key();
    let (file, transformed) = save(&db, &key);
    let (sealed, payload) = Sealed::open(&file, &transformed);

    let mut value = CANARY.as_bytes().to_vec();
    let hash = Sha512::digest(inner_stream_key(&payload));
    ChaCha20::new_from_slices(&hash[..32], &hash[32..44])
        .unwrap()
        .apply_keystream(&mut value);
    let binaries = format!(
        r#"<Meta><Binaries><Binary ID="0" Protected="True">{}</Binary></Binaries>"#,
        STANDARD.encode(value)
    );
    let meta = payload.windows(6).position(|w| w == b"<Meta>").unwrap();
    let file = sealed.seal([&payload[..meta], binaries.as_bytes(), &payload[meta + 6..]].concat());

    let opened = Database::open(&mut &file[..], key.clone()).unwrap();
    let data = &opened.iter_all_attachments().next().unwrap().data;
    assert!(data.is_protected());
    assert_eq!(&*data.reveal().unwrap(), CANARY.as_bytes());

    for (open, freed) in freed_by_opens(&file, &key, &transformed) {
        assert_no_canary(&freed, open);
    }
}
