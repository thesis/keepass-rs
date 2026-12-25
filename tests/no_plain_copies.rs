//! Checks that opening or saving a database leaves no copy of its secrets in freed memory.
#![cfg(feature = "save_kdbx4")]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::{Cell, RefCell},
    collections::HashMap,
    convert::TryInto,
    hint::black_box,
    io::Read,
};

use aes::Aes256;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chacha20::{
    cipher::{
        block_padding::Pkcs7, BlockCipherEncrypt, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, StreamCipher,
    },
    ChaCha20,
};
use hmac::{Hmac, KeyInit, Mac};
use keepass::{
    config::{CompressionConfig, DatabaseConfig, InnerCipherConfig, KdfConfig, OuterCipherConfig},
    db::{fields, Value},
    error::{CryptographyError, DatabaseOpenError},
    Database, DatabaseKey, TransformedKey,
};
use sha2::{Digest, Sha256, Sha512};
use twofish::Twofish;

mod common;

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
    DatabaseKey::new().with_password(&common::new_password())
}

fn transformed_key(file: &[u8], key: &DatabaseKey) -> TransformedKey {
    let (_, transformed) = Database::open_capturing_key(&mut &file[..], key.clone()).unwrap();
    transformed.unwrap()
}

fn save(db: &Database, key: &DatabaseKey) -> (Vec<u8>, TransformedKey) {
    let mut file = Vec::new();
    let captured = db.save_capturing_key(&mut file, key.clone()).unwrap();
    (file, captured.into_parts().0)
}

/// Whether `haystack` has a gzip stream that starts with `plain` when it is decompressed.
fn contains_gzipped(haystack: &[u8], plain: &[u8]) -> bool {
    (0..haystack.len())
        .filter(|&at| haystack[at..].starts_with(&[0x1f, 0x8b, 8]))
        .any(|at| {
            let mut start = vec![0; plain.len()];
            let mut stream = flate2::bufread::GzDecoder::new(&haystack[at..]);
            stream.read_exact(&mut start).is_ok() && start == plain
        })
}

/// A KDBX4 file taken apart. Its payload can be read when ChaCha20 is the outer cipher.
struct Sealed {
    /// The outer header, its hash and its HMAC.
    head: Vec<u8>,
    master_key: Vec<u8>,
    iv: Vec<u8>,
    hmac_key: Vec<u8>,
}

impl Sealed {
    /// Returns the encrypted payload too.
    fn parse(file: &[u8], transformed: &TransformedKey) -> (Self, Vec<u8>) {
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
        (sealed, payload)
    }

    /// Returns the decrypted payload too, as the file has it: perhaps compressed.
    fn open(file: &[u8], transformed: &TransformedKey) -> (Self, Vec<u8>) {
        let (sealed, mut payload) = Self::parse(file, transformed);
        sealed.outer_cipher().apply_keystream(&mut payload);
        (sealed, payload)
    }

    fn outer_cipher(&self) -> ChaCha20 {
        ChaCha20::new_from_slices(&self.master_key, &self.iv).unwrap()
    }

    fn block_key(&self, index: u64) -> Vec<u8> {
        Sha512::digest([&index.to_le_bytes()[..], &self.hmac_key].concat()).to_vec()
    }

    /// The file with another payload.
    fn seal(&self, mut payload: Vec<u8>) -> Vec<u8> {
        self.outer_cipher().apply_keystream(&mut payload);
        let mut file = self.head.clone();
        for (index, block) in [(0u64, &payload[..]), (1, &[])] {
            let index = index.to_le_bytes();
            let len = (block.len() as u32).to_le_bytes();
            let key = self.block_key(u64::from_le_bytes(index));
            let mut hmac = <Hmac<Sha256> as KeyInit>::new_from_slice(&key).unwrap();
            hmac.update(&[&index[..], &len, block].concat());
            file.extend_from_slice(&hmac.finalize().into_bytes());
            file.extend_from_slice(&len);
            file.extend_from_slice(block);
        }
        file
    }
}

fn decompress(payload: Vec<u8>, compression: &CompressionConfig) -> Vec<u8> {
    let mut plain = Vec::new();
    match compression {
        CompressionConfig::GZip => {
            flate2::bufread::GzDecoder::new(&payload[..])
                .read_to_end(&mut plain)
                .unwrap();
            plain
        }
        _ => payload,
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
fn opening_leaves_no_copy_of_the_document() {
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
    for (open, freed) in freed_by_opens(&file, &key, &transformed) {
        assert!(!contains(&freed, markup), "{}", open);
    }
}

/// The payload has the inner stream key at its start, and attachments in the clear. A small one
/// stays whole in the window of a gzip stream, and a large one makes a buffer grow.
#[test]
fn no_copy_of_the_payload_is_left() {
    for inner in [InnerCipherConfig::ChaCha20, InnerCipherConfig::Salsa20] {
        for compression in [CompressionConfig::None, CompressionConfig::GZip] {
            for fillers in [0, 50] {
                let what = format!("{:?}, {:?}, {} fillers", inner, compression, fillers);
                let mut db = database(inner.clone(), compression.clone());
                let mut root = db.root_mut();
                let mut entry = root.add_entry();
                entry.add_attachment("a", Value::protected(CANARY.as_bytes().to_vec()));
                for n in 0..fillers {
                    let filler = common::new_bytes(5000);
                    entry.add_attachment(format!("{}", n), Value::protected(filler));
                }

                let key = new_key();
                let mut file = Vec::new();
                let freed_by_save = freed_by(|| db.save(&mut file, key.clone()).unwrap());
                let transformed = transformed_key(&file, &key);
                let payload = decompress(Sealed::open(&file, &transformed).1, &compression);

                let [open, cancellable] = freed_by_opens(&file, &key, &transformed);
                for (work, freed) in [("save", freed_by_save), open, cancellable] {
                    let what = format!("{}, {}", work, what);
                    assert!(!contains(&freed, inner_stream_key(&payload)), "key, {}", what);
                    assert!(!contains_gzipped(&freed, &payload[..64]), "compressed, {}", what);
                    assert_no_canary(&freed, &what);
                }
            }
        }
    }
}

/// The key that the outer cipher takes opens the whole payload.
#[test]
fn no_copy_of_the_master_key_is_left_on_the_heap() {
    for outer in [
        OuterCipherConfig::AES256,
        OuterCipherConfig::Twofish,
        OuterCipherConfig::ChaCha20,
    ] {
        let mut db = database(InnerCipherConfig::ChaCha20, CompressionConfig::GZip);
        db.config.outer_cipher_config = outer.clone();
        let key = new_key();
        let mut file = Vec::new();
        let freed = freed_by(|| db.save(&mut file, key.clone()).unwrap());
        let transformed = transformed_key(&file, &key);
        let (sealed, _) = Sealed::parse(&file, &transformed);
        assert!(!contains(&freed, &sealed.master_key), "save, {:?}", outer);
        for (open, freed) in freed_by_opens(&file, &key, &transformed) {
            assert!(!contains(&freed, &sealed.master_key), "{}, {:?}", open, outer);
        }
    }
}

/// The file has its XML compressed, in blocks that each come with a hash. The first block is the
/// ten bytes of a gzip header, and only the payload has its hash.
#[test]
fn opening_a_kdbx3_file_leaves_no_copy_of_its_payload() {
    let name = "test_db_kdbx3_with_chacha20_protected_fields.kdbx";
    let file = std::fs::read(format!("tests/resources/{}", name)).unwrap();
    let key = common::fixture_key(name);
    let xml = Database::get_xml(&mut &file[..], key.clone()).unwrap();
    // From inside one tag to inside another, which only a copy of the document has.
    let tag = xml.windows(6).position(|w| w == b"</Key>").unwrap();
    let markup = &xml[tag..tag + 20];
    let block_hash = Sha256::digest([0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff]);

    let freed = freed_by(|| drop(Database::open(&mut &file[..], key).unwrap()));
    assert!(!contains(&freed, &block_hash));
    assert!(!contains(&freed, markup));
    assert!(!contains_gzipped(&freed, &xml[..64]));
}

/// The value of a field of a KDBX3 header, as the range of `file` that has it.
fn kdbx3_field(file: &[u8], id: u8) -> std::ops::Range<usize> {
    let mut at = 12;
    loop {
        let len = u16::from_le_bytes([file[at + 1], file[at + 2]]) as usize;
        if file[at] == id {
            return at + 3..at + 3 + len;
        }
        at += 3 + len;
    }
}

/// The cipher checks the padding once it has decrypted everything, so with the right key an error
/// comes after the whole payload was written out.
#[test]
fn a_kdbx3_file_with_a_damaged_end_leaves_no_copy_of_its_payload() {
    const CIPHER: u8 = 2;
    const MASTER_SEED: u8 = 4;
    const TRANSFORM_SEED: u8 = 5;
    const ROUNDS: u8 = 6;
    const IV: u8 = 7;
    const END: u8 = 0;

    let name = "test_db_kdbx3_with_chacha20_protected_fields.kdbx";
    let mut aes_file = std::fs::read(format!("tests/resources/{}", name)).unwrap();
    let field = |id| &aes_file[kdbx3_field(&aes_file, id)];

    let mut transformed = Sha256::digest(Sha256::digest(common::fixture_password(name)));
    let kdf = Aes256::new_from_slice(field(TRANSFORM_SEED)).unwrap();
    for _ in 0..u64::from_le_bytes(field(ROUNDS).try_into().unwrap()) {
        for half in transformed.chunks_exact_mut(16) {
            kdf.encrypt_block(half.try_into().unwrap());
        }
    }
    let master_key = Sha256::digest([field(MASTER_SEED), &Sha256::digest(transformed)].concat());
    let iv = field(IV).to_vec();
    let body = kdbx3_field(&aes_file, END).end;
    let payload = cbc::Decryptor::<Aes256>::new_from_slices(&master_key, &iv)
        .unwrap()
        .decrypt_padded_vec::<Pkcs7>(&aes_file[body..])
        .unwrap();

    let mut twofish_file = aes_file[..body].to_vec();
    let cipher = kdbx3_field(&aes_file, CIPHER);
    twofish_file[cipher].copy_from_slice(&0xad68f29f576f4bb9a36ad47af965346c_u128.to_be_bytes());
    twofish_file.extend(
        cbc::Encryptor::<Twofish>::new_from_slices(&master_key, &iv)
            .unwrap()
            .encrypt_padded_vec::<Pkcs7>(&payload),
    );

    for (outer, file) in [("AES", &mut aes_file), ("Twofish", &mut twofish_file)] {
        let key = common::fixture_key(name);
        Database::open(&mut &file[..], key.clone()).unwrap();

        *file.last_mut().unwrap() ^= 1;
        let mut result = None;
        let freed = freed_by(|| result = Some(Database::open(&mut &file[..], key)));
        assert!(
            matches!(
                result,
                Some(Err(DatabaseOpenError::Cryptography(
                    CryptographyError::InvalidPadding(_)
                )))
            ),
            "{}",
            outer
        );
        // The hash of the first block, which the payload has after 32 random bytes and an index.
        assert!(!contains(&freed, &payload[36..68]), "{}", outer);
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

    let mut compressed = Vec::new();
    flate2::bufread::GzEncoder::new(CANARY.as_bytes(), flate2::Compression::default())
        .read_to_end(&mut compressed)
        .unwrap();
    for (mut value, attribute) in [(CANARY.as_bytes().to_vec(), "False"), (compressed, "True")] {
        let hash = Sha512::digest(inner_stream_key(&payload));
        ChaCha20::new_from_slices(&hash[..32], &hash[32..44])
            .unwrap()
            .apply_keystream(&mut value);
        let binaries = format!(
            r#"<Meta><Binaries><Binary ID="0" Compressed="{}" Protected="True">{}</Binary></Binaries>"#,
            attribute,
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
            assert!(!contains_gzipped(&freed, CANARY.as_bytes()), "{}", open);
        }
    }
}

/// What `work` leaves in the memory it frees, and on the stack of the thread that runs it.
///
/// Not on 32-bit targets: CI runs those under qemu, where `/proc/self/mem` is not the program's own
/// memory.
#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
fn left_by<T: Send>(work: impl FnOnce() -> T + Send) -> (T, [(&'static str, Vec<u8>); 2]) {
    use std::os::unix::fs::FileExt;

    // Less than the thread's stack. A page it never used reads as zeros.
    const DEPTH: usize = 512 * 1024;

    // A new thread, so its stack holds nothing older.
    std::thread::scope(|scope| {
        let thread = scope.spawn(move || {
            // Ready before the work: each call after it writes over the stack it left.
            let memory = std::fs::File::open("/proc/self/mem").unwrap();
            let mut stack = vec![0; DEPTH];
            let mut result = None;
            let below = black_box(&raw const result) as usize - DEPTH;

            let freed = freed_by(|| result = Some(work()));
            memory.read_exact_at(&mut stack, below as u64).unwrap();
            (result.unwrap(), [("freed memory", freed), ("the stack", stack)])
        });
        thread.join().unwrap()
    })
}

#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
#[test]
fn left_by_sees_the_used_stack() {
    #[inline(never)]
    fn leave_on_the_stack(value: &[u8; 32]) {
        // The value is at the far end, out of reach of the calls that follow.
        let mut frame = [0; 1024];
        frame[..32].copy_from_slice(value);
        black_box(&frame);
    }

    let value: [u8; 32] = Sha256::digest(common::new_password()).into();
    let ((), [_, (_, stack)]) = left_by(|| leave_on_the_stack(&value));
    assert!(contains(&stack, &value));
}

/// Any of these opens the file. The hash of the password is as good as the password.
#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
#[test]
fn no_copy_of_a_derived_key_is_left() {
    let mut failures = Vec::new();
    for kdf in [
        KdfConfig::Aes { rounds: 10 },
        KdfConfig::Argon2id {
            iterations: 1,
            memory: 64 * 1024,
            parallelism: 1,
            version: argon2::Version::Version13,
        },
    ] {
        let mut db = database(InnerCipherConfig::ChaCha20, CompressionConfig::GZip);
        db.config.kdf_config = kdf.clone();
        let password = common::new_password();
        let key = DatabaseKey::new().with_password(&password);

        let ((file, transformed), saved) = left_by(|| save(&db, &key));
        let (_, opened) = left_by(|| drop(Database::open(&mut &file[..], key.clone()).unwrap()));
        // Fails once every key is derived, and before the XML parse uses the same stack.
        let mut damaged = file.clone();
        *damaged.last_mut().unwrap() ^= 1;
        let (_, refused) = left_by(|| Database::open(&mut &damaged[..], key.clone()).unwrap_err());

        let (sealed, _) = Sealed::parse(&file, &transformed);
        let element = Sha256::digest(&password);
        let keys = [
            ("password hash", element.to_vec()),
            ("composite key", Sha256::digest(element).to_vec()),
            ("transformed key", transformed.as_bytes().to_vec()),
            ("master key", sealed.master_key.clone()),
            ("HMAC key", sealed.hmac_key.clone()),
            ("header HMAC key", sealed.block_key(u64::MAX)),
            ("block HMAC key", sealed.block_key(0)),
        ];
        for (work, places) in [("save", &saved), ("open", &opened), ("failed open", &refused)] {
            for (place, memory) in places {
                for (name, key) in &keys {
                    // Half of a key is enough to notice. HMAC pads its key with these two bytes.
                    let is_left = [0, 0x36, 0x5c].iter().any(|pad| {
                        let padded: Vec<u8> = key.iter().map(|byte| byte ^ pad).collect();
                        padded.chunks(16).any(|part| contains(memory, part))
                    });
                    if is_left {
                        failures.push(format!("{work}, {kdf:?}: {name} in {place}"));
                    }
                }
            }
        }
    }
    assert!(failures.is_empty(), "{:#?}", failures);
}

#[test]
fn no_copy_of_a_key_file_is_left_on_the_heap() {
    let secret = common::new_password();
    let secret = Sha256::digest(secret);
    let base64 = STANDARD.encode(secret);
    let hex = hex::encode_upper(secret);
    let spaced = format!("\n  {} {}\n  ", &hex[..32], &hex[32..]);
    let xml = |version: &str, data: &str| {
        format!("<KeyFile><Meta><Version>{version}</Version></Meta><Key><Data>{data}</Data></Key></KeyFile>")
    };

    let db = database(InnerCipherConfig::ChaCha20, CompressionConfig::None);
    for (name, key_file) in [
        ("binary", secret.to_vec()),
        ("hex", hex.clone().into_bytes()),
        ("XML 1.0", xml("1.0", &base64).into_bytes()),
        ("XML 2.0", xml("2.0", &spaced).into_bytes()),
        (
            "XML with another text",
            xml("1.0", &format!("{base64}!")).into_bytes(),
        ),
    ] {
        let freed = freed_by(|| {
            let key = DatabaseKey::new().with_keyfile(&mut &key_file[..]).unwrap();
            db.save(&mut std::io::sink(), key).unwrap();
        });
        for form in [&secret[..], base64.as_bytes(), hex.as_bytes(), spaced.as_bytes()] {
            assert!(!contains(&freed, &form[..form.len() / 2]), "{}", name);
        }
    }
}

#[cfg(feature = "challenge_response")]
#[test]
fn no_copy_of_a_challenge_secret_is_left_on_the_heap() {
    let secret = &Sha256::digest(common::new_password())[..20];
    let key = DatabaseKey::new()
        .with_password(&common::new_password())
        .with_challenge_response_key(keepass::ChallengeResponseKey::LocalChallenge(hex::encode(secret)));
    let db = database(InnerCipherConfig::ChaCha20, CompressionConfig::None);
    let freed = freed_by(|| db.save(&mut std::io::sink(), key).unwrap());
    assert!(!contains(&freed, &secret[..8]));
}
