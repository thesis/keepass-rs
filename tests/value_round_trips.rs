//! Values that a save and an open must give back as they were.
#![cfg(feature = "save_kdbx4")]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::HashMap;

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

fn custom_data(value: CustomDataValue) -> HashMap<String, CustomDataItem> {
    let item = CustomDataItem {
        value: Some(value),
        last_modification_time: None,
    };
    HashMap::from([("key".to_string(), item)])
}

/// The value under "key" in the custom data of the database, its root group and its entry.
fn custom_data_values(db: &Database) -> [Option<CustomDataValue>; 3] {
    let value = |cd: &HashMap<String, CustomDataItem>| cd.get("key").and_then(|item| item.value.clone());
    let root = db.root();
    let entry = root.entries().next().expect("entry");
    [
        value(&db.meta.custom_data),
        value(&root.custom_data),
        value(&entry.custom_data),
    ]
}

fn database_with_custom_data(value: CustomDataValue) -> Database {
    let mut db = Database::new();
    db.meta.custom_data = custom_data(value.clone());
    let mut root = db.root_mut();
    root.custom_data = custom_data(value.clone());
    root.add_entry().edit(|e| e.custom_data = custom_data(value));
    db
}

/// A custom data string comes back as a string, whatever its text, also when the text is valid
/// base64.
#[test]
fn custom_data_strings_survive_a_round_trip() {
    for text in ["", "true", "abcd", "{}", "QUJD", "1000", "plain text", "AQIDBAU="] {
        let value = CustomDataValue::String(text.to_string());
        let back = round_trip(&database_with_custom_data(value.clone()));
        assert_eq!(
            custom_data_values(&back),
            [Some(value.clone()), Some(value.clone()), Some(value)]
        );
    }
}

/// The file stores custom data as text, so bytes come back as their base64 text.
#[test]
fn binary_custom_data_reads_back_as_base64_text() {
    let back = round_trip(&database_with_custom_data(CustomDataValue::Binary(vec![
        1, 2, 3, 4, 5,
    ])));
    let text = Some(CustomDataValue::String("AQIDBAU=".to_string()));
    assert_eq!(custom_data_values(&back), [text.clone(), text.clone(), text]);
}
