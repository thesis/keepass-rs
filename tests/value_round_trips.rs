//! Values that a save and an open must give back as they were.
#![cfg(feature = "save_kdbx4")]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::HashMap;

use keepass::db::{fields, CustomDataItem, CustomDataValue, Database};
use keepass::DatabaseKey;

mod common;
#[cfg(feature = "sealed")]
use common::upstream_names::*;

/// A new database with a cheap KDF. The default one runs 50 Argon2 passes on each save and open,
/// which is slow under the emulator CI runs the 32-bit tests in.
fn new_database() -> Database {
    let mut db = Database::new();
    db.config.kdf_config = common::fast_aes_kdf();
    db
}

fn round_trip(db: &Database) -> Database {
    let key = || DatabaseKey::new().with_password(common::demo_password());
    let mut bytes = Vec::new();
    db.save(&mut bytes, key()).expect("save");
    Database::open(&mut bytes.as_slice(), key()).expect("open")
}

/// Texts made only of whitespace, and texts with whitespace around or inside them. U+00A0 and
/// U+3000 are spaces to Unicode but not to XML.
const WHITESPACE_TEXTS: [&str; 15] = [
    " ",
    "   ",
    "\t",
    "\n",
    "\r\n",
    " \t \r\n ",
    "  leading",
    "trailing  ",
    " both ",
    "\tline one\nline two\n",
    "\n\nmiddle\r\n\r\n",
    "a\u{a0}",
    "\u{a0}",
    "\u{3000}",
    " \u{a0}\t",
];

fn string_item(text: &str) -> CustomDataItem {
    CustomDataItem {
        value: Some(CustomDataValue::String(text.to_string())),
        last_modification_time: None,
    }
}

/// Every text an entry, its history, a group and the custom data carry comes back as it was
/// written, whitespace included. One database carries every text: group and entry `i` carry
/// text `i`, and so does custom data key `i`.
///
/// Tags are left out: KeePass and KeePassXC trim each tag and split on tabs, and so does this
/// crate.
#[test]
fn whitespace_in_text_survives_a_round_trip() {
    let mut db = new_database();
    for (i, text) in WHITESPACE_TEXTS.iter().enumerate() {
        db.meta.custom_data.insert(i.to_string(), string_item(text));

        let mut root = db.root_mut();
        root.custom_data.insert(i.to_string(), string_item(text));
        {
            let mut group = root.add_group();
            group.name = text.to_string();
            group.notes = Some(text.to_string());
            group.default_autotype_sequence = Some(text.to_string());
            group
                .custom_data
                .insert("index".to_string(), string_item(&i.to_string()));
        }

        let mut entry = root.add_entry();
        entry.edit(|e| {
            for field in [
                fields::TITLE,
                fields::USERNAME,
                fields::URL,
                fields::NOTES,
                "Custom",
            ] {
                e.set_unprotected(field, *text);
            }
            e.set_protected(fields::PASSWORD, *text);
            e.set_protected("Custom protected", *text);
            e.override_url = Some(text.to_string());
            e.custom_data.insert("key".to_string(), string_item(text));
        });
        // The current title names the entry; the old one carries the text.
        entry.edit_tracking(|e| e.set_unprotected(fields::TITLE, i.to_string()));
    }

    let back = round_trip(&db);
    let root = back.root();
    assert_eq!(root.groups().count(), WHITESPACE_TEXTS.len());
    assert_eq!(root.entries().count(), WHITESPACE_TEXTS.len());

    for (i, text) in WHITESPACE_TEXTS.iter().enumerate() {
        let context = format!("{text:?}");
        let value = Some(CustomDataValue::String(text.to_string()));
        let text = Some(text.to_string());
        let index = Some(CustomDataValue::String(i.to_string()));

        let custom_data_value =
            |cd: &HashMap<String, CustomDataItem>, key: &str| cd.get(key).and_then(|item| item.value.clone());
        assert_eq!(
            custom_data_value(&back.meta.custom_data, &i.to_string()),
            value,
            "{context}"
        );
        assert_eq!(
            custom_data_value(&root.custom_data, &i.to_string()),
            value,
            "{context}"
        );

        let group = root
            .groups()
            .find(|g| custom_data_value(&g.custom_data, "index") == index)
            .expect("group");
        assert_eq!(Some(group.name.clone()), text, "{context}");
        assert_eq!(group.notes, text, "{context}");
        assert_eq!(group.default_autotype_sequence, text, "{context}");

        let entry = root
            .entries()
            .find(|e| e.get(fields::TITLE) == Some(i.to_string().as_str()))
            .expect("entry");
        let old = entry.historical(0).expect("history");
        for field in [fields::USERNAME, fields::URL, fields::NOTES, "Custom"] {
            assert_eq!(entry.get(field).map(str::to_string), text, "{field} {context}");
            assert_eq!(old.get(field).map(str::to_string), text, "old {field} {context}");
        }
        assert_eq!(
            old.get(fields::TITLE).map(str::to_string),
            text,
            "old title {context}"
        );
        for field in [fields::PASSWORD, "Custom protected"] {
            assert_eq!(entry.get(field).map(str::to_string), text, "{field} {context}");
            assert!(entry.fields.get(field).expect("field").is_protected());
        }
        assert!(!entry.fields.get(fields::NOTES).expect("field").is_protected());
        assert_eq!(entry.override_url, text, "{context}");
        assert_eq!(custom_data_value(&entry.custom_data, "key"), value, "{context}");
    }
}

/// The database name, description and default user name come back as they were written,
/// whitespace included. Each holds one text, so this saves one small database per text.
#[test]
fn whitespace_in_database_text_survives_a_round_trip() {
    for text in WHITESPACE_TEXTS {
        let mut db = new_database();
        db.meta.database_name = Some(text.to_string());
        db.meta.database_description = Some(text.to_string());
        db.meta.default_username = Some(text.to_string());

        let back = round_trip(&db);
        let context = format!("{text:?}");
        let text = Some(text.to_string());
        assert_eq!(back.meta.database_name, text, "{context}");
        assert_eq!(back.meta.database_description, text, "{context}");
        assert_eq!(back.meta.default_username, text, "{context}");
    }
}

/// A database whose meta, root group and entry carry `values[i]` under custom data key `i`.
fn database_with_custom_data(values: &[CustomDataValue]) -> Database {
    let items: HashMap<String, CustomDataItem> = values
        .iter()
        .enumerate()
        .map(|(i, value)| {
            let item = CustomDataItem {
                value: Some(value.clone()),
                last_modification_time: None,
            };
            (i.to_string(), item)
        })
        .collect();

    let mut db = new_database();
    db.meta.custom_data = items.clone();
    let mut root = db.root_mut();
    root.custom_data = items.clone();
    root.add_entry().edit(|e| e.custom_data = items);
    db
}

/// The value under custom data key `key` in the database, its root group and its entry.
fn custom_data_values(db: &Database, key: &str) -> [Option<CustomDataValue>; 3] {
    let value = |cd: &HashMap<String, CustomDataItem>| cd.get(key).and_then(|item| item.value.clone());
    let root = db.root();
    let entry = root.entries().next().expect("entry");
    [
        value(&db.meta.custom_data),
        value(&root.custom_data),
        value(&entry.custom_data),
    ]
}

/// A custom data string comes back as a string, whatever its text, also when the text is valid
/// base64.
#[test]
fn custom_data_strings_survive_a_round_trip() {
    let texts = ["", "true", "abcd", "{}", "QUJD", "1000", "plain text", "AQIDBAU="];
    let values: Vec<_> = texts
        .iter()
        .map(|text| CustomDataValue::String(text.to_string()))
        .collect();
    let back = round_trip(&database_with_custom_data(&values));
    for (i, value) in values.into_iter().enumerate() {
        assert_eq!(
            custom_data_values(&back, &i.to_string()),
            [Some(value.clone()), Some(value.clone()), Some(value)]
        );
    }
}

/// The file stores custom data as text, so bytes come back as their base64 text.
#[test]
fn binary_custom_data_reads_back_as_base64_text() {
    let back = round_trip(&database_with_custom_data(&[CustomDataValue::Binary(vec![
        1, 2, 3, 4, 5,
    ])]));
    let text = Some(CustomDataValue::String("AQIDBAU=".to_string()));
    assert_eq!(custom_data_values(&back, "0"), [text.clone(), text.clone(), text]);
}
