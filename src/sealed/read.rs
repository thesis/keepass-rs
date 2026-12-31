//! The functions that read a KDB or KDBX3 file, with what they leave behind wiped.
//!
//! Downstream fork addition; see `FORK.md`.
//!
//! The code is upstream's, in ordinary memory: `kdb.rs` and `kdbx3.rs`. Here its stack is wiped, and
//! refused memory becomes an error of its own.

use super::wiping::wipe_stack_after;
use crate::{
    config::DatabaseConfig,
    crypt::CryptographyError,
    db::{Database, DatabaseFormatError, DatabaseOpenError},
    format::{
        kdb, kdbx3, kdbx4,
        xml_db::{entry::UnprotectError, ParseXmlError},
    },
    key::DatabaseKey,
    variant::InnerCipher,
};

pub(crate) use crate::format::kdbx4::{decrypt_kdbx4, parse_kdbx4};

pub(crate) fn parse_kdb(data: &[u8], db_key: &DatabaseKey) -> Result<Database, DatabaseOpenError> {
    wipe_stack_after(|| kdb::parse_kdb(data, db_key)).map_err(refused_memory)
}

pub(crate) fn parse_kdbx3(data: &[u8], db_key: &DatabaseKey) -> Result<Database, DatabaseOpenError> {
    wipe_stack_after(|| kdbx3::parse_kdbx3(data, db_key)).map_err(refused_memory)
}

#[allow(clippy::type_complexity)]
pub(crate) fn decrypt_kdbx3(
    data: &[u8],
    db_key: &DatabaseKey,
) -> Result<(DatabaseConfig, Box<dyn InnerCipher>, zeroize::Zeroizing<Vec<u8>>), DatabaseOpenError> {
    wipe_stack_after(|| kdbx3::decrypt_kdbx3(data, db_key)).map_err(refused_memory)
}

/// Refused memory is no fault of the file, so it is an error of the open, wherever it comes from.
pub(crate) fn refused_memory(error: DatabaseOpenError) -> DatabaseOpenError {
    use {kdbx3::Kdbx3OpenError, kdbx4::Kdbx4OpenError};
    match error {
        DatabaseOpenError::Cryptography(CryptographyError::Value(error))
        | DatabaseOpenError::Format(
            DatabaseFormatError::Kdbx3(Kdbx3OpenError::Xml(ParseXmlError::Unprotect(UnprotectError::Decrypt(
                CryptographyError::Value(error),
            ))))
            | DatabaseFormatError::Kdbx4(Kdbx4OpenError::Xml(ParseXmlError::Unprotect(UnprotectError::Decrypt(
                CryptographyError::Value(error),
            )))),
        ) => error.into(),
        error => error,
    }
}
