//! What differs with the feature `sealed`, under one name for both builds.
//!
//! Downstream fork addition; see `FORK.md`. Code that is the same in both builds uses these names, so
//! that it needs no `cfg` of its own.

/// What decrypts the protected values of a file that is read.
pub(crate) use crate::crypt::ciphers::Cipher as InnerCipher;
/// What encrypts the protected values of a file that is written.
#[cfg(feature = "save_kdbx4")]
pub(crate) use crate::crypt::ciphers::Cipher as InnerEncryptor;

#[cfg(feature = "sealed")]
pub(crate) use crate::format::xml_db::deferred::ProtectedValues;

/// Without `sealed`, the values are in the document that serde reads.
#[cfg(not(feature = "sealed"))]
pub(crate) struct ProtectedValues;

/// The functions that read a file.
pub(crate) use crate::format::{
    kdb::parse_kdb,
    kdbx3::{decrypt_kdbx3, parse_kdbx3},
    kdbx4::{decrypt_kdbx4, parse_kdbx4},
};
