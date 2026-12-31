//! What happens when the process may not lock memory: errors, and never a wrong answer. A program that
//! allows ordinary memory gets no error.
#![cfg(all(
    feature = "sealed",
    target_os = "linux",
    feature = "save_kdbx4",
    feature = "_merge"
))]
#![allow(clippy::unwrap_used)]

mod common;

use keepass::{
    config::KdfConfig,
    db::{fields, DatabaseOpenError, DatabaseSaveError, Value, ValueError},
    Database, DatabaseKey, Protection, TransformedKey,
};

fn assert_refused(error: Option<impl std::error::Error>) {
    let error = error.unwrap().to_string();
    assert!(error.contains("ulimit -l"), "{}", error);
}

/// The limit is for a whole process, so this has to be the only test in this file.
#[test]
fn refused_memory_is_an_error_until_the_program_allows_ordinary_memory() {
    let mut db = Database::new();
    db.config.kdf_config = KdfConfig::Aes { rounds: 10 };
    let id = db.root_mut().add_entry().id();
    let mut entry = db.entry_mut(id).unwrap();
    entry.protect(fields::PASSWORD, "first").unwrap();
    entry.set_unprotected(fields::USERNAME, "user");
    entry.add_attachment("file", Value::seal(b"data".to_vec()).unwrap());
    let modified = entry.times.last_modification;

    // The same content, encrypted again.
    let mut same = db.clone();
    let mut entry = same.entry_mut(id).unwrap();
    entry.protect(fields::PASSWORD, "first").unwrap();

    let key = DatabaseKey::new().with_password(&common::new_password());
    let mut file = Vec::new();
    db.save(&mut file, key.clone()).unwrap();
    assert!(db == same);

    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: passes a live local.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &none) }, 0);

    let mut entry = db.entry_mut(id).unwrap();
    // This needs more than is left from before, and gives that up. So all that follows has nothing.
    assert_refused(entry.reveal_password().err());
    assert!(matches!(Value::<String>::seal("new"), Err(ValueError::Memory(_))));
    assert_refused(entry.fields[fields::PASSWORD].reveal().err());
    // What is not protected still reads.
    assert_eq!(entry.reveal_username().unwrap().as_deref(), Some("user"));
    assert_eq!(entry.fields[fields::PASSWORD].len(), 5);

    assert_refused(entry.protect(fields::PASSWORD, "second").err());
    assert_refused(entry.protect("New", "second").err());
    entry.edit_tracking(|e| assert_refused(e.protect("New", "second").err()));
    let entry = db.entry(id).unwrap();
    assert_eq!(entry.fields[fields::PASSWORD].len(), 5);
    assert!(!entry.fields.contains_key("New"));

    // `==` can only say no, and a merge must not go by that.
    let value = |db: &Database| db.entry(id).unwrap().fields[fields::PASSWORD].clone();
    assert!(value(&db) == value(&db));
    assert!(value(&db) != value(&same));
    assert_refused(value(&db).is_same(&value(&same)).err());
    assert_refused(db.merge(&same).err());
    assert_eq!(modified, same.entry(id).unwrap().times.last_modification);

    let error = Database::open(&mut &file[..], key.clone()).err();
    assert!(
        matches!(error, Some(DatabaseOpenError::SecureMemory(_))),
        "{:?}",
        error
    );
    assert_refused(error);
    let mut out = Vec::new();
    let error = db.save(&mut out, key.clone()).err();
    assert!(
        matches!(error, Some(DatabaseSaveError::SecureMemory(_))),
        "{:?}",
        error
    );
    assert_refused(error);
    assert!(TransformedKey::from_bytes([1; 32]).is_err());

    // The same, now that it is allowed.
    assert_eq!(keepass::protection(), Protection::Locked);
    keepass::allow_ordinary_memory();
    assert_eq!(keepass::protection(), Protection::Locked);
    assert_eq!(TransformedKey::from_bytes([1; 32]).unwrap().as_bytes(), &[1; 32]);
    assert_eq!(keepass::protection(), Protection::EncryptedOnly);

    let opened = Database::open(&mut &file[..], key.clone()).unwrap();
    assert!(opened.entry(id).unwrap().fields[fields::PASSWORD]
        .is_same(&value(&same))
        .unwrap());
    assert!(value(&db) == value(&same));
    db.merge(&same).unwrap();
    let mut entry = db.entry_mut(id).unwrap();
    entry.protect(fields::PASSWORD, "second").unwrap();
    assert_eq!(entry.reveal_password().unwrap().as_deref(), Some("second"));
    let mut out = Vec::new();
    db.save(&mut out, key.clone()).unwrap();
    let again = Database::open(&mut &out[..], key).unwrap();
    assert!(again == db);
}
