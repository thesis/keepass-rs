//! Checks that opening a database leaves no copy of a protected value in freed memory.
#![cfg(feature = "save_kdbx4")]
#![allow(clippy::unwrap_used)]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

use keepass::{
    config::{CompressionConfig, DatabaseConfig, InnerCipherConfig, KdfConfig},
    db::fields,
    Database, DatabaseKey,
};

/// What the protected values start with. The other is its Base64 form, whatever follows it.
const CANARY: &[u8] = b"canary-protected-value";
const CANARY_BASE64: &[u8] = b"Y2FuYXJ5LXByb3RlY3RlZC12YWx1";

thread_local! {
    static WATCHING: Cell<bool> = const { Cell::new(false) };
    static LEAKS: Cell<usize> = const { Cell::new(0) };
}

/// Looks for the canary in each block the watching thread frees. A block that grows counts as freed,
/// since its old contents can stay behind.
struct Watcher;

#[global_allocator]
static WATCHER: Watcher = Watcher;

unsafe impl GlobalAlloc for Watcher {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // Zeroed, so that every byte `dealloc` reads is initialized.
        System.alloc_zeroed(layout)
    }

    // `realloc` keeps its default, which allocates, copies and then calls `dealloc`.

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        if WATCHING.get() {
            let bytes = std::slice::from_raw_parts(block, layout.size());
            if contains(bytes, CANARY) || contains(bytes, CANARY_BASE64) {
                LEAKS.set(LEAKS.get() + 1);
            }
        }
        System.dealloc(block, layout)
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

fn leaks(work: impl FnOnce()) -> usize {
    LEAKS.set(0);
    WATCHING.set(true);
    work();
    WATCHING.set(false);
    LEAKS.get()
}

#[test]
fn watcher_finds_a_copy() {
    assert_eq!(leaks(|| drop(CANARY.to_vec())), 1);
    assert_eq!(leaks(|| drop([b"text", CANARY_BASE64].concat())), 1);
}

/// The database is dropped while the allocator watches, so this covers the memory it still held after
/// the open as well as the memory the open freed.
#[test]
fn opening_leaves_no_copy_of_a_protected_value() {
    for inner in [InnerCipherConfig::ChaCha20, InnerCipherConfig::Salsa20] {
        for compression in [CompressionConfig::None, CompressionConfig::GZip] {
            let mut config = DatabaseConfig::default();
            config.inner_cipher_config = inner.clone();
            config.compression_config = compression;
            config.kdf_config = KdfConfig::Aes { rounds: 10 };
            let mut db = Database::with_config(config);
            let value = |suffix: usize| format!("{}{}", std::str::from_utf8(CANARY).unwrap(), suffix);
            for n in 0..20 {
                let mut root = db.root_mut();
                let mut entry = root.add_entry();
                entry.edit(|e| e.set_protected(fields::PASSWORD, value(n)));
                entry.edit_tracking(|e| e.set_protected(fields::PASSWORD, value(n + 100)));
                entry.edit(|e| e.set_protected("Custom", value(n + 200)));
            }

            let password: String = (0..4).map(|_| rand::random::<char>()).collect();
            let key = || DatabaseKey::new().with_password(&password);
            let mut file = Vec::new();
            db.save(&mut file, key()).unwrap();
            let (_, transformed) = Database::open_capturing_key(&mut &file[..], key()).unwrap();
            let transformed = transformed.unwrap();

            let count = leaks(|| {
                let opened = Database::open(&mut &file[..], key()).unwrap();
                assert!(opened == db);
            });
            assert_eq!(count, 0, "open, {:?}", inner);

            let count = leaks(|| {
                let open = Database::open_with_transformed_key_cancellable;
                assert!(open(&mut &file[..], &transformed, &|| true).unwrap() == db);
            });
            assert_eq!(count, 0, "cancellable open, {:?}", inner);
        }
    }
}
