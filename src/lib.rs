#![doc = include_str!("../README.md")]
#![recursion_limit = "1024"]
#![cfg_attr(feature = "sealed", allow(unused_imports))] // of what only the other build uses

#[cfg_attr(feature = "sealed", allow(dead_code))]
mod compression;
#[cfg_attr(feature = "sealed", allow(dead_code))]
pub mod config;
pub(crate) mod crypt;
pub mod db;
pub mod error;
pub(crate) mod format;

mod key;
#[cfg(feature = "sealed")]
mod sealed;
#[cfg(test)]
mod test_credentials;
#[cfg(all(test, feature = "sealed"))]
#[path = "../tests/common/upstream_names.rs"]
mod upstream_names;
mod variant;

#[cfg(all(test, feature = "sealed"))]
extern crate self as keepass;

pub use self::db::Database;
#[cfg(feature = "sealed")]
pub use self::sealed::transformed_key::{CapturedKdf, TransformedKey};
#[cfg(feature = "sealed")]
#[doc(inline)]
pub use sealed_values::{allow_ordinary_memory, protection, Protection, PROTECTION};

pub use self::format::DatabaseVersion;

/// Current database format version supported for saving.
pub const CURRENT_TARGET_DATABASE_VERSION: DatabaseVersion =
    DatabaseVersion::KDB4(self::format::KDBX4_CURRENT_MINOR_VERSION);

#[cfg(feature = "challenge_response")]
pub use self::key::ChallengeResponseKey;
pub use self::key::DatabaseKey;
