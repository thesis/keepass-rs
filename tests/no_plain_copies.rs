//! Checks that opening a database leaves no copy of its secrets in freed memory.
#![cfg(all(feature = "sealed", feature = "save_kdbx4"))]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::{Cell, RefCell},
    collections::HashMap,
    convert::TryInto,
    hint::black_box,
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use chacha20::{
    cipher::{KeyIvInit, StreamCipher},
    ChaCha20,
};
use hmac::{Hmac, KeyInit, Mac};
use keepass::{
    config::{CompressionConfig, DatabaseConfig, InnerCipherConfig, KdfConfig, OuterCipherConfig},
    db::fields,
    Database, DatabaseKey, TransformedKey,
};
use sha2::{Digest, Sha256, Sha512};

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

/// A KDBX4 file taken apart, with ChaCha20 as its outer cipher.
struct Sealed {
    /// The outer header, its hash and its HMAC.
    head: Vec<u8>,
    master_key: Vec<u8>,
    iv: Vec<u8>,
    hmac_key: Vec<u8>,
}

impl Sealed {
    /// Returns the decrypted payload too, as the file has it: perhaps compressed.
    fn open(file: &[u8], transformed: &TransformedKey) -> (Self, Vec<u8>) {
        let mut fields = HashMap::new();
        let mut at = 12;
        loop {
            let len = u32::from_le_bytes(file[at + 1..at + 5].try_into().unwrap()) as usize;
            fields.insert(file[at], &file[at + 5..at + 5 + len]);
            let end = file[at] == 0;
            at += 5 + len;
            if end {
                break;
            }
        }
        let (seed, iv) = (fields[&4], fields[&7]);
        let master_key = Sha256::digest([seed, transformed.as_bytes()].concat());
        let sealed = Sealed {
            head: file[..at + 64].to_vec(),
            master_key: master_key.to_vec(),
            iv: iv.to_vec(),
            hmac_key: Sha512::digest([seed, transformed.as_bytes(), &[1]].concat()).to_vec(),
        };

        let mut payload = Vec::new();
        at += 64;
        while at < file.len() {
            let len = u32::from_le_bytes(file[at + 32..at + 36].try_into().unwrap()) as usize;
            payload.extend_from_slice(&file[at + 36..at + 36 + len]);
            at += 36 + len;
        }
        sealed.outer_cipher().apply_keystream(&mut payload);
        (sealed, payload)
    }

    fn outer_cipher(&self) -> ChaCha20 {
        ChaCha20::new_from_slices(&self.master_key, &self.iv).unwrap()
    }

    /// The file with another payload.
    fn seal(&self, mut payload: Vec<u8>) -> Vec<u8> {
        self.outer_cipher().apply_keystream(&mut payload);
        let mut file = self.head.clone();
        for (index, block) in [(0u64, &payload[..]), (1, &[])] {
            let index = index.to_le_bytes();
            let len = (block.len() as u32).to_le_bytes();
            let key = Sha512::digest([&index[..], &self.hmac_key].concat());
            let mut hmac = <Hmac<Sha256> as KeyInit>::new_from_slice(&key).unwrap();
            hmac.update(&[&index[..], &len, block].concat());
            file.extend_from_slice(&hmac.finalize().into_bytes());
            file.extend_from_slice(&len);
            file.extend_from_slice(block);
        }
        file
    }
}

/// The inner stream key in a decompressed payload, which starts with the stream's ID.
fn inner_stream_key(payload: &[u8]) -> &[u8] {
    assert_eq!(payload[..5], [1, 4, 0, 0, 0]);
    assert_eq!(payload[9], 2);
    let len = u32::from_le_bytes(payload[10..14].try_into().unwrap()) as usize;
    &payload[14..14 + len]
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
                entry.edit(|e| e.set_protected(fields::PASSWORD, format!("{}{}", CANARY, n)));
                entry.edit_tracking(|e| e.set_protected(fields::PASSWORD, format!("{} {}", CANARY, n)));
                entry.edit(|e| e.set_protected("Custom", format!("{}-{}", CANARY, n)));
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
        e.set_protected(fields::PASSWORD, "p".repeat(23));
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
            .edit(|e| e.set_protected(fields::PASSWORD, CANARY));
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
    assert_eq!(data.get(), CANARY.as_bytes());

    for (open, freed) in freed_by_opens(&file, &key, &transformed) {
        assert_no_canary(&freed, open);
    }
}
