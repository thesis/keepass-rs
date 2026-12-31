//! Compares the values, and the KDBX4 reader, of the feature `sealed` with upstream's, which are still in
//! `src/db/types/value.rs` and `src/format/kdbx4/` and which the package `keepass-upstream` builds
//! without the feature.
//!
//! A change that upstream makes to those does not reach `src/sealed/value.rs`,
//! `src/format/kdbx4/sealed.rs`, `src/format/xml_db/deferred.rs` or the crate `sealed-values` by itself.
//! If a file here shows the difference, one of these tests fails after the merge.
#![cfg(all(feature = "sealed", feature = "save_kdbx4", not(target_arch = "wasm32")))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::{collections::BTreeMap, fs};

use common::taken_apart::Sealed;
use keepass as new;
use keepass::{
    config::{CompressionConfig, InnerCipherConfig, OuterCipherConfig},
    db::{CustomDataItem, CustomDataValue, Value},
};
use keepass_upstream as old;

/// Every way in which the two readers differ on purpose, for a file that neither may open: a part of
/// upstream's error and of ours, as `Debug` shows them, and why.
///
/// The challenge-response file is not compared, for a reason that [`fixtures`] gives.
const INTENDED: &[(&str, &str, &str)] = &[
    (
        "InnerHeader(",
        "InnerHeader(Invalid)",
        "`sealed-values` has one error for a damaged inner header",
    ),
    (
        "Io(",
        "invalid gzip stream",
        "`sealed-values` has one error for gzip data that is damaged or cut off",
    ),
    (
        "corrupt gzip stream",
        "InnerHeader(",
        "`sealed-values` reads the inner header as it decompresses, before the checksum at the end",
    ),
];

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

        /// `None` in place of an error stands for a panic.
        pub fn open(file: &[u8], key: &super::Key) -> Result<$package::Database, Option<String>> {
            std::panic::catch_unwind(|| $package::Database::parse(file, self::key(key)))
                .map_err(|_| None)?
                .map_err(|error| Some(format!("{error:?}")))
        }

        pub fn save(db: &$package::Database, key: &super::Key) -> Vec<u8> {
            let mut file = Vec::new();
            db.save(&mut file, self::key(key)).unwrap();
            file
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

impl Key {
    fn password(password: &str) -> Self {
        Key {
            password: Some(password.to_string()),
            key_file: None,
        }
    }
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

/// A database that has everything a file can hold, for one choice of ciphers and KDF.
fn everything(combo: &common::Combo) -> new::Database {
    let mut db = combo.rich_database();
    let text = |value: &str| CustomDataItem {
        value: Some(CustomDataValue::String(value.to_string())),
        last_modification_time: jiff::civil::date(2020, 2, 29).at(1, 2, 3, 0).into(),
    };
    db.meta.default_username = Some("Zoë <&> \"x\"".to_string());
    db.meta.maintenance_history_days = Some(30);
    db.meta.history_max_items = Some(-1);
    db.meta.settings_changed = Some(jiff::civil::date(1999, 12, 31).at(0, 0, 0, 0));
    db.meta.custom_data.insert("first".to_string(), text("1000"));
    db.meta.custom_data.insert("second".to_string(), text(" a\nb "));
    db.deleted_objects.insert(
        uuid::Uuid::from_u128(7),
        Some(jiff::civil::date(2001, 1, 1).at(0, 0, 0, 0)),
    );
    db.deleted_objects.insert(
        uuid::Uuid::from_u128(8),
        Some(jiff::civil::date(2002, 1, 1).at(0, 0, 0, 0)),
    );

    let mut root = db.root_mut();
    let mut outer = root.add_group();
    outer.name = "outer".to_string();
    outer.notes = Some("two\nlines".to_string());
    outer.custom_data.insert("in a group".to_string(), text("x"));
    let mut inner = outer.add_group();
    inner.name = "inner".to_string();
    inner.set_icon_builtin(48);
    let mut entry = inner.add_entry();
    entry.override_url = Some("cmd://x".to_string());
    entry.foreground_color = Some("#102030".parse().unwrap());
    entry.tags = vec!["b".to_string(), "a".to_string()];
    entry.autotype = Some(new::db::AutoType {
        enabled: true,
        default_sequence: Some("{PASSWORD}{ENTER}".to_string()),
        data_transfer_obfuscation: Default::default(),
        associations: vec![new::db::AutoTypeAssociation {
            window: "a*".to_string(),
            sequence: "{USERNAME}".to_string(),
        }],
    });
    for (n, value) in ["", " ", "\r\n\t", "<b>&amp;", "\u{fffd}\u{1f511}é", "]]>"]
        .iter()
        .enumerate()
    {
        entry.protect(format!("protected {n}"), *value).unwrap();
        entry.set_unprotected(format!("plain {n}"), *value);
    }
    entry.protect("long", "0123456789abcdef".repeat(300)).unwrap();
    // Longer than one of the parts that attachments are encrypted and written in. Tests are built without
    // optimization, so two of the choices have to do.
    let has_long = [
        "aes256+gz+inner-chacha20+aeskdf",
        "chacha20+none+inner-salsa20+aeskdf",
    ];
    let long = if has_long.contains(&combo.label) {
        1_100_000
    } else {
        5_000
    };
    let long: Vec<_> = (0..long).map(|n: u32| (n.wrapping_mul(31) >> 5) as u8).collect();
    entry.add_attachment("long", Value::seal(long).unwrap());
    entry.add_attachment("empty", Value::seal(vec![]).unwrap());
    entry.add_attachment("empty and plain", Value::unprotected(vec![]));
    for n in 0..3 {
        entry.edit_tracking(|entry| {
            entry.protect("Password", format!("past {n}")).unwrap();
            entry.set_unprotected("Title", format!("title {n}"));
        });
    }
    // After the edits: an icon in memory does not list the past versions that have it.
    entry.set_icon_custom_new(vec![1, 2, 3, 4]);
    db
}

fn choices() -> Vec<common::Combo> {
    let mut combos = common::round_trip_combos();
    let mut plain = common::fast_combo();
    plain.label = "inner-plain";
    plain.inner_cipher = InnerCipherConfig::Plain;
    combos.push(plain);
    combos
}

fn combo_key(combo: &common::Combo) -> Key {
    match &combo.master_key {
        common::MasterKey::Password(password) => Key::password(password),
        common::MasterKey::Keyfile(file) => Key {
            password: None,
            key_file: Some(file.to_bytes()),
        },
        common::MasterKey::PasswordAndKeyfile(password, file) => Key {
            password: Some(password.to_string()),
            key_file: Some(file.to_bytes()),
        },
    }
}

/// Opens `file` with both readers and returns what they found, which has to be the same.
fn open_with_both(file: &[u8], key: &Key, what: &str) -> (new::Database, old::Database) {
    let ours = ours::open(file, key).unwrap_or_else(|error| panic!("{}, our reader: {:?}", what, error));
    let upstreams =
        upstreams::open(file, key).unwrap_or_else(|error| panic!("{}, upstream's: {:?}", what, error));
    ours::contents(&ours).assert_same(&upstreams::contents(&upstreams), what);
    (ours, upstreams)
}

#[test]
fn values_are_the_same_as_upstreams() {
    let fixtures = fixtures();
    assert!(fixtures.len() >= 17, "{} fixtures", fixtures.len());
    for (name, file, key) in &fixtures {
        let same = |a: &new::Database, b: &old::Database, what: &str| {
            ours::contents(a).assert_same(&upstreams::contents(b), &format!("{name} {what}"));
        };
        let (mut ours, mut upstreams) = open_with_both(file, key, name);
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

#[test]
fn every_choice_of_ciphers_opens_the_same() {
    std::thread::scope(|scope| {
        for combos in choices().chunks(6) {
            let combos = combos.to_vec();
            scope.spawn(move || {
                for combo in combos {
                    let key = combo_key(&combo);
                    let db = everything(&combo);
                    let (read, upstreams) = open_with_both(&ours::save(&db, &key), &key, combo.label);
                    ours::contents(&db).assert_same(&ours::contents(&read), combo.label);
                    open_with_both(&upstreams::save(&upstreams, &key), &key, combo.label);
                }
            });
        }
    });
}

/// What both readers say about a file, which has to be the same or in [`INTENDED`]. Returns true if
/// they opened it.
fn same_answer(file: &[u8], key: &Key, what: &str, unlike: &mut BTreeMap<String, usize>) -> bool {
    let (ours, upstreams) = (ours::open(file, key), upstreams::open(file, key));
    match (ours, upstreams) {
        (Ok(ours), Ok(upstreams)) => {
            ours::contents(&ours).assert_same(&upstreams::contents(&upstreams), what);
            return true;
        }
        (Err(Some(ours)), Err(upstreams)) => {
            let upstreams = upstreams.unwrap_or_else(|| "panic".to_string());
            let intended =
                |(theirs, our, _): &(&str, &str, &str)| upstreams.contains(theirs) && ours.contains(our);
            if ours != upstreams && !INTENDED.iter().any(intended) {
                *unlike.entry(format!("{upstreams} | {ours}")).or_default() += 1;
            }
        }
        (Err(None), _) => panic!("{}: our reader panics", what),
        (ours, upstreams) => panic!("{what}: ours {:?}, upstream's {:?}", ours.err(), upstreams.err()),
    }
    false
}

fn assert_no_difference(unlike: BTreeMap<String, usize>) {
    assert!(unlike.is_empty(), "upstream's error | ours: {:#?}", unlike);
}

/// A small file with a protected value, an attachment and history.
fn small(outer: OuterCipherConfig, compression: CompressionConfig) -> (new::Database, Key) {
    let mut combo = common::fast_combo();
    combo.outer_cipher = outer;
    combo.compression = compression;
    let mut db = combo.minimal_database();
    let mut root = db.root_mut();
    let mut entry = root.add_entry();
    entry.protect("Password", "opened by both").unwrap();
    entry.add_attachment("a", Value::seal(b"attachment".to_vec()).unwrap());
    entry.edit_tracking(|entry| entry.protect("Password", "again").unwrap());
    (db, combo_key(&combo))
}

/// Runs `check` on every number below `count`, on a few threads, and returns the differences it noted.
fn for_each(count: usize, check: impl Fn(usize, &mut BTreeMap<String, usize>) + Sync) {
    let mut all = BTreeMap::new();
    std::thread::scope(|scope| {
        let check = &check;
        let threads: Vec<_> = (0..4)
            .map(|first| {
                scope.spawn(move || {
                    let mut unlike = BTreeMap::new();
                    (first..count).step_by(4).for_each(|n| check(n, &mut unlike));
                    unlike
                })
            })
            .collect();
        for thread in threads {
            for (difference, times) in thread.join().unwrap() {
                *all.entry(difference).or_default() += times;
            }
        }
    });
    assert_no_difference(all);
}

/// Cut off or changed at each place, and with a wrong key. The MACs find nearly all of it.
#[test]
fn a_damaged_file_gets_the_same_answer() {
    let mut unlike = BTreeMap::new();
    for (name, file, key) in fixtures() {
        let wrong = Key {
            password: Some("wrong".to_string()),
            ..key
        };
        assert!(!same_answer(&file, &wrong, &name, &mut unlike));
    }
    for (n, outer) in [
        OuterCipherConfig::AES256,
        OuterCipherConfig::Twofish,
        OuterCipherConfig::ChaCha20,
    ]
    .iter()
    .enumerate()
    {
        let (db, key) = small(outer.clone(), CompressionConfig::GZip);
        let file = ours::save(&db, &key);
        let rounds = file
            .windows(8)
            .position(|part| part == 8u64.to_le_bytes())
            .unwrap();
        let rounds = rounds..rounds + 8;
        let longer = [&file[..], b"more"].concat();
        same_answer(&longer, &key, "longer", &mut unlike);
        // Each cipher gets a third of the places.
        for_each(file.len() / 3, |at, unlike| {
            let at = 3 * at + n;
            same_answer(
                &file[..at],
                &key,
                &format!("cut at {at} of {}", file.len()),
                unlike,
            );
            // Another version, or another number of rounds, which can keep a reader busy for days if it does
            // not check the hash of the header first.
            if at < 12 || rounds.contains(&at) {
                return;
            }
            let mut damaged = file.clone();
            damaged[at] ^= 1 << (at / 3 % 8);
            same_answer(&damaged, &key, &format!("changed at {at}"), unlike);
        });
    }
    assert_no_difference(unlike);
}

/// Damage under good MACs: what a broken writer, or one with the key, could put in a file.
#[test]
fn a_damaged_payload_gets_the_same_answer() {
    for compression in [CompressionConfig::None, CompressionConfig::GZip] {
        let (db, key) = small(OuterCipherConfig::ChaCha20, compression.clone());
        let file = ours::save(&db, &key);
        let db_key = new::DatabaseKey::new().with_password(key.password.as_deref().unwrap());
        let (_, transformed) = new::Database::open_capturing_key(&mut &file[..], db_key).unwrap();
        let (sealed, payload) = Sealed::open(&file, &transformed.unwrap());
        assert!(same_answer(
            &sealed.seal(payload.clone()),
            &key,
            "whole",
            &mut BTreeMap::new()
        ));
        for_each(payload.len(), |at, unlike| {
            let cut = sealed.seal(payload[..at].to_vec());
            same_answer(&cut, &key, &format!("cut at {at} of {}", payload.len()), unlike);
            let mut damaged = payload.clone();
            damaged[at] ^= 1 << (at % 8);
            same_answer(&sealed.seal(damaged), &key, &format!("changed at {at}"), unlike);
        });
    }
}
