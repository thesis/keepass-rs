//! Compares the values of the feature `sealed` with upstream's, which are still in
//! `src/db/types/value.rs` and which the package `keepass-upstream` builds without the feature.
//!
//! A change that upstream makes to its values does not reach `src/sealed/value.rs` or
//! `src/format/xml_db/deferred.rs` by itself. If a file here shows the difference, one of these tests
//! fails after the merge.
#![cfg(all(feature = "sealed", not(target_arch = "wasm32")))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::{collections::BTreeMap, fs};

use keepass as new;
use keepass::db::Value;
use keepass_upstream as old;

/// What two databases have to agree on.
#[derive(PartialEq, Eq, Clone)]
struct Contents {
    /// The `Debug` text of the whole database, so a field that upstream adds is in it from the start.
    /// Sets and maps are in order, and a protected value shows only that it is protected.
    debug: String,
    /// Each field and attachment: whether it is protected, and its bytes.
    values: BTreeMap<String, (bool, Vec<u8>)>,
}

impl Contents {
    /// Fails with the lines that differ. A value is not shown.
    fn assert_same(&self, other: &Contents, what: &str) {
        let differ: Vec<_> = self
            .debug
            .lines()
            .zip(other.debug.lines())
            .filter(|(a, b)| a != b)
            .take(5)
            .collect();
        assert!(self.debug == other.debug, "{}: {:#?}", what, differ);
        let names = |c: &Contents| c.values.keys().cloned().collect::<Vec<_>>();
        assert_eq!(names(self), names(other), "{what}");
        for (name, value) in &self.values {
            assert!(*value == other.values[name], "{}: {} differs", what, name);
        }
    }
}

/// `Debug` text with the members of each `{}` in order.
fn in_order(debug: &str) -> String {
    fn opens(line: &str) -> bool {
        line.ends_with(['{', '[', '('])
    }
    /// What is left of the block that `first` opens, and the line that closes it.
    fn block(lines: &mut std::str::Lines<'_>, first: &str) -> (String, String) {
        let mut members = Vec::new();
        let mut end = String::new();
        while let Some(line) = lines.next().map(str::trim) {
            if line.starts_with(['}', ']', ')']) {
                end = line.to_string();
                break;
            }
            let mut member = line.to_string();
            let mut last = line.to_string();
            // The key of a map can have lines of its own: `Id(`, the number, `): Entry {`.
            while opens(&last) {
                let (inside, close) = block(lines, &last);
                if !last.ends_with("Protected(") {
                    member = member + "\n" + &inside;
                }
                member = member + "\n" + &close;
                last = close;
            }
            members.push(member);
        }
        if first.ends_with('{') {
            members.sort();
        }
        (members.join("\n"), end)
    }
    block(&mut debug.lines(), "").0
}

/// The same code for both packages, whose types are not the same to the compiler.
macro_rules! package {
    ($package:ident) => {
        pub fn contents(db: &$package::Database) -> super::Contents {
            let mut values = std::collections::BTreeMap::new();
            for entry in db.iter_all_entries() {
                let past = entry
                    .history
                    .iter()
                    .flat_map(|history| history.get_entries());
                for (n, version) in std::iter::once(&*entry).chain(past).enumerate() {
                    for (name, value) in &version.fields {
                        values.insert(
                            format!("{:?} version {n} field {name}", entry.id()),
                            (value.is_protected(), value.bytes()),
                        );
                    }
                }
            }
            for entry in db.iter_all_entries() {
                for (name, attachment) in entry.attachments_named() {
                    let data = &attachment.data;
                    values.insert(
                        format!("{:?} attachment {name}", entry.id()),
                        (data.is_protected(), data.bytes()),
                    );
                }
            }
            for attachment in db.iter_all_attachments() {
                let data = &attachment.data;
                values.insert(
                    format!("{:?}", attachment.id()),
                    (data.is_protected(), data.bytes()),
                );
            }
            super::Contents {
                debug: super::in_order(&format!("{db:#?}")),
                values,
            }
        }

        pub fn open(file: &[u8], key: &super::Key) -> $package::Database {
            $package::Database::parse(file, self::key(key)).unwrap()
        }

        /// Changes every entry in each way that takes or makes a protected value, and returns what was
        /// said on the way.
        pub fn change(db: &mut $package::Database) -> Vec<String> {
            use $package::db::Value;
            let mut said = Vec::new();
            let before = db.clone();
            let mut ids: Vec<_> = db.iter_all_entries().map(|entry| entry.id()).collect();
            ids.sort_by_key(|id| id.uuid());
            for (n, id) in ids.into_iter().enumerate() {
                let mut entry = db.entry_mut(id).unwrap();
                entry.set(
                    "Password",
                    <Value<String>>::secret(format!("n\u{e9}w {n}").into()),
                );
                entry.set("Empty", <Value<String>>::secret(Vec::new()));
                entry.set("Now protected", <Value<String>>::secret(b"text".to_vec()));
                entry.set("Now protected", Value::unprotected("not any more"));
                let data = <Value<Vec<u8>>>::secret(vec![n as u8; 100]);
                entry.add_attachment("added", data);
                entry.edit_tracking(|entry| {
                    entry.set("Password", <Value<String>>::secret(b"later".to_vec()));
                });
                entry.times.last_modification = Some(jiff::civil::date(2090, 1, 1).at(0, 0, 0, 0));
                for (name, value) in &entry.fields {
                    said.push(format!(
                        "{n} {name}: {value} {} {} {} {}",
                        value.len(),
                        value.is_empty(),
                        *value == <Value<String>>::secret(b"later".to_vec()),
                        *value == Value::unprotected("not any more"),
                    ));
                }
            }
            said.push(format!("{} {}", *db == before, *db == db.clone()));
            said.sort();
            said
        }

        /// Merges `db` into `before`, and returns what that changed.
        #[cfg(feature = "_merge")]
        pub fn merge(before: &mut $package::Database, db: &$package::Database) -> Vec<String> {
            let log = before.merge(db).unwrap();
            let events = log.events.iter().map(|event| format!("{event:?}"));
            let mut said: Vec<_> = events.chain(log.warnings).collect();
            // A merge goes through a map of the entries.
            said.sort();
            said
        }

        fn key(key: &super::Key) -> $package::DatabaseKey {
            let mut out = $package::DatabaseKey::new();
            if let Some(password) = &key.password {
                out = out.with_password(password);
            }
            if let Some(mut key_file) = key.key_file.as_deref() {
                out = out.with_keyfile(&mut key_file).unwrap();
            }
            out
        }
    };
}

trait Bytes {
    fn bytes(&self) -> Vec<u8>;
    /// A protected value.
    fn secret(bytes: Vec<u8>) -> Self;
}
impl Bytes for Value<String> {
    fn secret(bytes: Vec<u8>) -> Self {
        Value::seal(String::from_utf8(bytes).unwrap()).unwrap()
    }
    fn bytes(&self) -> Vec<u8> {
        self.reveal().unwrap().as_bytes().to_vec()
    }
}
impl Bytes for Value<Vec<u8>> {
    fn secret(bytes: Vec<u8>) -> Self {
        Value::seal(bytes).unwrap()
    }
    fn bytes(&self) -> Vec<u8> {
        self.reveal().unwrap().to_vec()
    }
}
impl Bytes for old::db::Value<String> {
    fn secret(bytes: Vec<u8>) -> Self {
        old::db::Value::protected(String::from_utf8(bytes).unwrap())
    }
    fn bytes(&self) -> Vec<u8> {
        self.get().as_bytes().to_vec()
    }
}
impl Bytes for old::db::Value<Vec<u8>> {
    fn secret(bytes: Vec<u8>) -> Self {
        old::db::Value::protected(bytes)
    }
    fn bytes(&self) -> Vec<u8> {
        self.get().clone()
    }
}

mod ours {
    use super::{new, Bytes as _};
    package!(new);
}
mod upstreams {
    use super::{old, Bytes as _};
    package!(old);
}

#[derive(Default, Clone)]
struct Key {
    password: Option<String>,
    key_file: Option<Vec<u8>>,
}

fn resource(name: &str) -> Vec<u8> {
    fs::read(format!("{}/tests/resources/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

/// Every KDBX4 file in `tests/resources` with its key. One that no key opens fails the tests.
fn fixtures() -> Vec<(String, Vec<u8>, Key)> {
    let passwords = String::from_utf8(resource("passwords.txt")).unwrap();
    let mut names: Vec<String> = fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/resources"))
        .unwrap()
        .map(|file| file.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".kdbx"))
        .collect();
    names.sort();
    let mut out = Vec::new();
    for name in names {
        let file = resource(&name);
        if !matches!(
            new::Database::get_version(&mut &file[..]),
            Ok(new::config::DatabaseVersion::KDB4(_))
        ) {
            continue;
        }
        // The response to a challenge is made in `src/key`, which both builds share.
        if name == "test_db_with_challenge_response_key.kdbx" {
            continue;
        }
        let stem = name.strip_suffix(".kdbx").unwrap();
        let key = Key {
            password: match stem {
                "test_db_kdbx4_with_totp_sha512_entry" => Some("test".to_string()),
                _ => common::password_in(&passwords, &name),
            },
            key_file: match stem {
                "test_db_kdbx4_with_keyfile" => Some(resource("test_key.key")),
                _ => fs::read(format!(
                    "{}/tests/resources/{stem}.keyx",
                    env!("CARGO_MANIFEST_DIR")
                ))
                .ok(),
            },
        };
        out.push((name, file, key));
    }
    out
}

#[test]
fn values_are_the_same_as_upstreams() {
    let fixtures = fixtures();
    assert!(fixtures.len() >= 17, "{} fixtures", fixtures.len());
    for (name, file, key) in &fixtures {
        let same = |a: &new::Database, b: &old::Database, what: &str| {
            ours::contents(a).assert_same(&upstreams::contents(b), &format!("{name} {what}"));
        };
        let (mut ours, mut upstreams) = (ours::open(file, key), upstreams::open(file, key));
        same(&ours, &upstreams, "as opened");
        #[cfg(feature = "_merge")]
        let (mut merged, mut upstreams_merged) = (ours.clone(), upstreams.clone());

        assert_eq!(
            ours::change(&mut ours),
            upstreams::change(&mut upstreams),
            "{name}"
        );
        same(&ours, &upstreams, "with changes");

        #[cfg(feature = "_merge")]
        {
            let log = ours::merge(&mut merged, &ours);
            assert_eq!(log, upstreams::merge(&mut upstreams_merged, &upstreams), "{name}");
            // A merge takes entries in no fixed order, and gives new attachments an ID in that order. So
            // only the values are compared, and an attachment by its name.
            let [mut merged, mut theirs] = [ours::contents(&merged), upstreams::contents(&upstreams_merged)];
            for contents in [&mut merged, &mut theirs] {
                contents.debug.clear();
                contents
                    .values
                    .retain(|name, _| !name.starts_with("AttachmentId"));
            }
            merged.assert_same(&theirs, &format!("{name} merged"));
        }
    }
}
