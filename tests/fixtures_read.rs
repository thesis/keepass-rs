//! What the fork reads from the fixture files beside what upstream's tests check.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use std::{fs::File, path::Path};

use common::fixture_password;
#[cfg(feature = "sealed")]
use keepass::config::KdfConfig;
use keepass::{
    db::{CustomDataValue, DatabaseOpenError},
    Database, DatabaseKey,
};

/// KeePassXC writes `KPXC_DECRYPTION_TIME_PREFERENCE` as the text "1000", which is also valid
/// base64.
#[test]
fn custom_data_written_by_keepassxc_reads_as_strings() -> Result<(), DatabaseOpenError> {
    let name = "test_db_kdbx4_pykeepass_fields_after_history.kdbx";
    let db = Database::open(
        &mut File::open(Path::new("tests/resources").join(name))?,
        DatabaseKey::new().with_password(&fixture_password(name)),
    )?;

    let value = |key| db.meta.custom_data.get(key).and_then(|item| item.value.clone());
    assert_eq!(
        value("KPXC_DECRYPTION_TIME_PREFERENCE"),
        Some(CustomDataValue::String("1000".to_string()))
    );
    assert_eq!(
        value("_LAST_MODIFIED"),
        Some(CustomDataValue::String(
            "Sun Jan 12 03:51:58 2020 GMT".to_string()
        ))
    );

    let name = "test_db_kdbx41_features.kdbx";
    let db = Database::open(
        &mut File::open(Path::new("tests/resources").join(name))?,
        DatabaseKey::new().with_password(&fixture_password(name)),
    )?;
    let groups = db.iter_all_groups().map(|g| g.custom_data.clone());
    let entries = db.iter_all_entries().map(|e| e.custom_data.clone());
    for custom_data in std::iter::once(db.meta.custom_data.clone())
        .chain(groups)
        .chain(entries)
    {
        for (key, item) in custom_data {
            assert!(
                matches!(item.value, Some(CustomDataValue::String(_))),
                "{key}: {:?}",
                item.value
            );
        }
    }

    Ok(())
}

#[cfg(feature = "sealed")]
#[test]
fn test_get_kdf_config() -> Result<(), DatabaseOpenError> {
    let path = Path::new("tests/resources/test_db_kdbx41_features.kdbx");
    let kdf_config = Database::get_kdf_config(&mut File::open(path)?)?;
    assert_eq!(kdf_config, KdfConfig::Aes { rounds: 100 });

    let path = Path::new("tests/resources/test_db_kdbx4_with_password_argon2id.kdbx");
    let kdf_config = Database::get_kdf_config(&mut File::open(path)?)?;
    assert!(matches!(
        kdf_config,
        KdfConfig::Argon2id {
            iterations: 1,
            memory: 1048576,
            parallelism: 2,
            ..
        }
    ));

    // A file may ask for any amount of memory. Reading the request must not try to grant it.
    let mut file = std::fs::read(path)?;
    let memory = 1048576u64.to_le_bytes();
    let at = file.windows(8).position(|w| w == memory).unwrap();
    file[at..at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    let kdf_config = Database::get_kdf_config(&mut file.as_slice())?;
    assert!(matches!(kdf_config, KdfConfig::Argon2id { memory: u64::MAX, .. }));

    let path = Path::new("tests/resources/test_db_with_password.kdbx");
    let kdf_config = Database::get_kdf_config(&mut File::open(path)?)?;
    assert!(matches!(kdf_config, KdfConfig::Aes { .. }));

    let path = Path::new("tests/resources/test_db_kdb_with_password.kdb");
    let kdf_config = Database::get_kdf_config(&mut File::open(path)?)?;
    assert!(matches!(kdf_config, KdfConfig::Aes { .. }));

    let path = Path::new("tests/resources/broken_random_data.kdbx");
    assert!(Database::get_kdf_config(&mut File::open(path)?).is_err());

    Ok(())
}
