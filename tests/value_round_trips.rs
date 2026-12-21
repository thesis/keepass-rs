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

/// Every text an entry, its history, a group and the database carry comes back as it was
/// written, whitespace included.
///
/// Tags are left out: KeePass and KeePassXC trim each tag and split on tabs, and so does this
/// crate.
#[test]
fn whitespace_in_text_survives_a_round_trip() {
    for text in WHITESPACE_TEXTS {
        let mut db = Database::new();
        db.meta.database_name = Some(text.to_string());
        db.meta.database_description = Some(text.to_string());
        db.meta.default_username = Some(text.to_string());
        db.meta.custom_data = custom_data(CustomDataValue::String(text.to_string()));

        let mut root = db.root_mut();
        root.custom_data = custom_data(CustomDataValue::String(text.to_string()));
        {
            let mut group = root.add_group();
            group.name = text.to_string();
            group.notes = Some(text.to_string());
            group.default_autotype_sequence = Some(text.to_string());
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
                e.set_unprotected(field, text);
            }
            e.set_protected(fields::PASSWORD, text);
            e.set_protected("Custom protected", text);
            e.override_url = Some(text.to_string());
            e.custom_data = custom_data(CustomDataValue::String(text.to_string()));
        });
        entry.edit_tracking(|e| e.set_unprotected(fields::TITLE, "changed"));

        let back = round_trip(&db);
        let context = format!("{text:?}");
        let text = Some(text.to_string());
        assert_eq!(back.meta.database_name, text, "{context}");
        assert_eq!(back.meta.database_description, text, "{context}");
        assert_eq!(back.meta.default_username, text, "{context}");

        let root = back.root();
        let group = root.groups().next().expect("group");
        assert_eq!(Some(group.name.clone()), text, "{context}");
        assert_eq!(group.notes, text, "{context}");
        assert_eq!(group.default_autotype_sequence, text, "{context}");

        let entry = root.entries().next().expect("entry");
        let old = entry.historical(0).expect("history");
        for field in [fields::USERNAME, fields::URL, fields::NOTES, "Custom"] {
            assert_eq!(entry.get(field).map(str::to_string), text, "{field} {context}");
            assert_eq!(old.get(field).map(str::to_string), text, "old {field} {context}");
        }
        assert_eq!(entry.get(fields::TITLE), Some("changed"));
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

        let value = text.map(CustomDataValue::String);
        assert_eq!(
            custom_data_values(&back),
            [value.clone(), value.clone(), value],
            "{context}"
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
