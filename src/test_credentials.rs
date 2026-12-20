//! Credentials for the crate's unit tests, as `tests/common/mod.rs` gives
//! them to the integration tests: the fixture databases' passwords from
//! `tests/resources/passwords.txt`, and random ones for databases a test
//! makes itself, so no test writes a credential in its source.

#![allow(clippy::expect_used, clippy::unwrap_used)]

/// The password of the fixture database `name` in `tests/resources`.
pub(crate) fn fixture_password(name: &str) -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/resources/passwords.txt");
    let list = std::fs::read_to_string(path).expect("read tests/resources/passwords.txt");
    list.lines()
        .filter(|line| !line.starts_with('#'))
        .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
        .map(str::to_owned)
        .unwrap_or_else(|| panic!("tests/resources/passwords.txt lists no password for {}", name))
}

/// `len` random bytes, for a key file, seed or IV a test makes itself.
pub(crate) fn new_bytes(len: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    getrandom::fill(&mut bytes).expect("random bytes");
    bytes
}

/// A new random password, for a database a test makes itself.
pub(crate) fn new_password() -> String {
    hex::encode(new_bytes(16))
}
