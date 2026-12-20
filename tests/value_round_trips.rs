//! Values that a save and an open must give back as they were.
#![cfg(feature = "save_kdbx4")]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use keepass::db::{fields, CustomDataItem, CustomDataValue, Database};
use keepass::DatabaseKey;

mod common;

fn round_trip(db: &Database) -> Database {
    let key = || DatabaseKey::new().with_password(common::demo_password());
    let mut bytes = Vec::new();
    db.save(&mut bytes, key()).expect("save");
    Database::open(&mut bytes.as_slice(), key()).expect("open")
}

/// A field, a tag and a group name made only of whitespace come back as
/// they were written.
///
/// They come back empty: quick-xml's deserializer skips a text event that
/// is all whitespace (`skip_whitespaces`, and it does not honour
/// `xml:space`), so `<Value>   </Value>` reads as an empty value. The
/// smallest fix is likely on the writer: write a value that is all
/// whitespace with its characters as references (`&#32;`), which every
/// XML reader decodes and which quick-xml does not treat as blank text.
#[test]
#[ignore = "whitespace-only text reads back empty"]
fn whitespace_only_text_survives_a_round_trip() {
    for text in [" ", "   ", "\t", "\n", " \t \n "] {
        let mut db = Database::new();
        let mut root = db.root_mut();
        root.add_group().name = text.to_string();
        root.add_entry().edit(|e| {
            e.set_unprotected(fields::TITLE, text);
            e.set_unprotected("Custom", text);
            e.tags = vec![text.to_string()];
        });

        let back = round_trip(&db);
        let root = back.root();
        let entry = root.entries().next().expect("entry");
        assert_eq!(entry.get(fields::TITLE), Some(text), "title {:?}", text);
        assert_eq!(entry.get("Custom"), Some(text), "field {:?}", text);
        assert_eq!(entry.tags, vec![text.to_string()], "tag {:?}", text);
        assert_eq!(
            root.groups().next().expect("group").name,
            text,
            "group name {:?}",
            text
        );
    }
}

/// A custom data string comes back as a string, whatever its text.
///
/// One that is also valid base64, the empty string included, comes back as
/// bytes: `CustomDataValue` is written as plain text either way, and the
/// reader decodes any text that parses as base64. The format gives no
/// marker for which was meant, so the fix is on the reader: read every
/// custom data value as a string, and leave decoding to the caller that
/// stored bytes, or write binary values with a marker the reader checks.
#[test]
#[ignore = "a custom data string that is valid base64 reads back as bytes"]
fn custom_data_strings_survive_a_round_trip() {
    for text in ["", "true", "abcd", "{}", "QUJD"] {
        let mut db = Database::new();
        db.root_mut().add_entry().edit(|e| {
            e.custom_data.insert(
                "key".to_string(),
                CustomDataItem {
                    value: Some(CustomDataValue::String(text.to_string())),
                    last_modification_time: None,
                },
            );
        });

        let back = round_trip(&db);
        let root = back.root();
        let entry = root.entries().next().expect("entry");
        let value = entry.custom_data.get("key").and_then(|item| item.value.clone());
        assert_eq!(
            value,
            Some(CustomDataValue::String(text.to_string())),
            "{:?}",
            text
        );
    }
}
