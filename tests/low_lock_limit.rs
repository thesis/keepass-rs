//! A process that may lock 64 kB, the limit on Linux before 5.16 and in some containers. That is too
//! little to open a compressed file, unless the program allows ordinary memory.
#![cfg(all(feature = "sealed", target_os = "linux", feature = "save_kdbx4"))]
#![allow(clippy::unwrap_used)]

mod common;

use keepass::{
    config::{CompressionConfig, KdfConfig},
    db::{fields, DatabaseOpenError},
    Database, DatabaseKey, Protection,
};

/// The limit is for a whole process, so this has to be the only test in this file.
#[test]
fn a_program_can_allow_ordinary_memory_for_a_compressed_file() {
    let key = DatabaseKey::new().with_password(&common::new_password());
    let mut db = Database::new();
    db.config.kdf_config = KdfConfig::Aes { rounds: 10 };
    assert_eq!(db.config.compression_config, CompressionConfig::GZip);
    for i in 0..50 {
        db.root_mut().add_entry().edit(|e| {
            e.set_unprotected(fields::TITLE, format!("entry {}", i));
            e.protect(fields::PASSWORD, format!("value {}", i)).unwrap();
        });
    }
    let mut file = Vec::new();
    db.save(&mut file, key.clone()).unwrap();
    drop(db);

    let limit = libc::rlimit {
        rlim_cur: 64 << 10,
        rlim_max: 64 << 10,
    };
    // SAFETY: passes a live local.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) }, 0);

    let error = Database::open(&mut &file[..], key.clone()).err();
    assert!(
        matches!(error, Some(DatabaseOpenError::SecureMemory(_))),
        "{:?}",
        error
    );
    assert_eq!(keepass::protection(), Protection::Locked);

    keepass::allow_ordinary_memory();
    // The stack a thread has by default, whatever the environment says.
    let work = move || {
        let db = Database::open(&mut &file[..], key.clone()).unwrap();
        assert_eq!(keepass::protection(), Protection::EncryptedOnly);
        let read = |db: &Database| {
            let root = db.root();
            let entry = root.find_entry("entry 7").unwrap().unwrap();
            let password = entry.reveal_password().unwrap().unwrap();
            assert_eq!(&*password, "value 7");
        };
        read(&db);
        let mut saved = Vec::new();
        db.save(&mut saved, key.clone()).unwrap();
        let again = Database::open(&mut &saved[..], key).unwrap();
        assert_eq!(again.iter_all_entries().count(), 50);
        read(&again);
    };
    let thread = std::thread::Builder::new().stack_size(2 << 20);
    thread.spawn(work).unwrap().join().unwrap();
}
