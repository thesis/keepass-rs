use std::io::Read;

use thiserror::Error;

use crate::{
    config::{DatabaseVersion, KdfConfig},
    db::Database,
    format::{
        kdb::{self, parse_kdb},
        kdbx3::{self, decrypt_kdbx3, parse_kdbx3},
        kdbx4::{
            self, decrypt_kdbx4, parse_kdbx4, parse_kdbx4_capturing, parse_kdbx4_with_transformed_key,
            parse_kdbx4_with_transformed_key_cancellable,
        },
        DatabaseVersionParseError,
    },
    DatabaseKey, TransformedKey,
};

impl Database {
    /// Parse a database from a std::io::Read
    pub fn open(source: &mut dyn std::io::Read, key: DatabaseKey) -> Result<Database, DatabaseOpenError> {
        let mut data = Vec::new();
        source.read_to_end(&mut data)?;

        Database::parse(data.as_ref(), key)
    }

    /// Parse a database from a byte slice
    pub fn parse(data: &[u8], key: DatabaseKey) -> Result<Database, DatabaseOpenError> {
        let database_version = DatabaseVersion::parse(data)?;

        match database_version {
            DatabaseVersion::KDB(_) => parse_kdb(data, &key),
            DatabaseVersion::KDB2(_) => Err(DatabaseOpenError::UnsupportedVersion),
            DatabaseVersion::KDB3(_) => parse_kdbx3(data, &key),
            DatabaseVersion::KDB4(_) => parse_kdbx4(data, &key),
        }
    }

    /// Helper function to load a database into its internal XML chunks
    pub fn get_xml(source: &mut dyn std::io::Read, key: DatabaseKey) -> Result<Vec<u8>, DatabaseOpenError> {
        let mut data = Vec::new();
        source.read_to_end(&mut data)?;

        let database_version = DatabaseVersion::parse(data.as_ref())?;

        let mut xml = match database_version {
            DatabaseVersion::KDB(_) => return Err(DatabaseOpenError::UnsupportedVersion),
            DatabaseVersion::KDB2(_) => return Err(DatabaseOpenError::UnsupportedVersion),
            DatabaseVersion::KDB3(_) => decrypt_kdbx3(data.as_ref(), &key)?.2,
            DatabaseVersion::KDB4(_) => decrypt_kdbx4(data.as_ref(), &key)?.3,
        };

        Ok(std::mem::take(&mut *xml))
    }

    /// Get the version of a database without decrypting it
    pub fn get_version(source: &mut dyn std::io::Read) -> Result<DatabaseVersion, DatabaseOpenError> {
        let mut data = vec![0; DatabaseVersion::get_version_header_size()];
        source.read_exact(&mut data)?;
        let version = DatabaseVersion::parse(data.as_ref())?;
        Ok(version)
    }

    /// Get the KDF parameters of a database without a key, and without running the KDF
    ///
    /// Opening a database runs the KDF its header names, at whatever cost the header sets. A
    /// caller that opens files from elsewhere can read the parameters first and refuse a file
    /// whose KDF would take too long or use too much memory. Nothing authenticates the header
    /// until a key is checked against it, so the parameters are only what the file claims.
    pub fn get_kdf_config(source: &mut dyn std::io::Read) -> Result<KdfConfig, DatabaseOpenError> {
        let mut data = Vec::new();
        source.read_to_end(&mut data)?;

        match DatabaseVersion::parse(data.as_ref())? {
            DatabaseVersion::KDB(_) => kdb::get_kdf_config(&data),
            DatabaseVersion::KDB2(_) => Err(DatabaseOpenError::UnsupportedVersion),
            DatabaseVersion::KDB3(_) => kdbx3::get_kdf_config(&data),
            DatabaseVersion::KDB4(_) => kdbx4::get_kdf_config(&data),
        }
    }

    /// Like [`Database::open`], but for KDBX4 also return the post-KDF
    /// transformed key, so a caller can cache it and skip the KDF on a later
    /// open of the same on-disk state. Returns `None` for KDBX3/KDB, which
    /// have no fast path.
    pub fn open_capturing_key(
        source: &mut dyn std::io::Read,
        key: DatabaseKey,
    ) -> Result<(Database, Option<TransformedKey>), DatabaseOpenError> {
        let mut data = Vec::new();
        source.read_to_end(&mut data)?;

        match DatabaseVersion::parse(data.as_ref())? {
            DatabaseVersion::KDB4(_) => {
                let (db, transformed) = parse_kdbx4_capturing(data.as_ref(), &key)?;
                Ok((db, Some(TransformedKey::from_derived(&transformed)?)))
            }
            _ => Ok((Database::parse(data.as_ref(), key)?, None)),
        }
    }

    /// Open a KDBX4 database using a previously-captured transformed key,
    /// skipping the (expensive) KDF. The supplied key is combined with the
    /// file's master seed and verified via the header HMAC: a stale or wrong
    /// key fails with an incorrect-key error and never decrypts. Only KDBX4 has
    /// this fast path; other versions return `UnsupportedVersion`.
    pub fn open_with_transformed_key(
        source: &mut dyn std::io::Read,
        transformed_key: &TransformedKey,
    ) -> Result<Database, DatabaseOpenError> {
        let mut data = Vec::new();
        source.read_to_end(&mut data)?;

        match DatabaseVersion::parse(data.as_ref())? {
            DatabaseVersion::KDB4(_) => {
                parse_kdbx4_with_transformed_key(data.as_ref(), transformed_key.as_bytes())
            }
            _ => Err(DatabaseOpenError::UnsupportedVersion),
        }
    }

    /// Like [`Database::open_with_transformed_key`], but stoppable: the
    /// open calls `proceed` between bounded pieces of work and, once it
    /// returns false, stops and fails with [`DatabaseOpenError::Cancelled`].
    ///
    /// Each stage consults `proceed` at least once per megabyte it works
    /// through: reading `source`, checking the HMAC block stream,
    /// decrypting, decompressing, and the XML parse, which reads its input
    /// through a reader that fails once `proceed` says stop. Turning the
    /// parsed XML into a [`Database`] is not interrupted.
    ///
    /// The buffers the open holds plaintext or keys in (the decrypted and
    /// decompressed payload, the inner stream key) are wiped before it
    /// returns, whatever it returns.
    pub fn open_with_transformed_key_cancellable(
        source: &mut dyn std::io::Read,
        transformed_key: &TransformedKey,
        proceed: &dyn Fn() -> bool,
    ) -> Result<Database, DatabaseOpenError> {
        let mut data = Vec::new();
        loop {
            if !proceed() {
                return Err(DatabaseOpenError::Cancelled);
            }
            let read = std::io::Read::take(&mut *source, crate::cancel::CHUNK as u64).read_to_end(&mut data)?;
            if read == 0 {
                break;
            }
        }

        match DatabaseVersion::parse(data.as_ref())? {
            DatabaseVersion::KDB4(_) => {
                parse_kdbx4_with_transformed_key_cancellable(data.as_ref(), transformed_key.as_bytes(), proceed)
            }
            _ => Err(DatabaseOpenError::UnsupportedVersion),
        }
    }
}

/// Errors that can occur when opening a database
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DatabaseOpenError {
    /// I/O errors that can occur while reading the database from the source
    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// An unexpected end of file was encountered while reading the database
    #[error("Unexpected end of file")]
    UnexpectedEof,

    /// Errors related to parsing the database version from the file header
    #[error(transparent)]
    VersionParse(#[from] DatabaseVersionParseError),

    /// Attempted to open a database with an unsupported version
    #[error("Unsupported database version")]
    UnsupportedVersion,

    /// Errors related to the database key, such as incorrect keys
    #[error(transparent)]
    Key(#[from] crate::key::DatabaseKeyError),

    /// Errors related to decryption
    #[error(transparent)]
    Cryptography(#[from] crate::crypt::CryptographyError),

    /// Errors related to parsing the database format
    #[error(transparent)]
    Format(#[from] DatabaseFormatError),

    /// Secure-memory allocation for the captured transformed key failed
    #[error(transparent)]
    SecureMemory(#[from] shrouded::ShroudError),

    /// The caller's `proceed` check returned false during a cancellable
    /// open, such as [`Database::open_with_transformed_key_cancellable`]
    #[error("Open cancelled")]
    Cancelled,
}

/// Format-specific database parsing errors
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DatabaseFormatError {
    /// Errors related to parsing KDB files
    #[error(transparent)]
    Kdb(#[from] crate::format::kdb::KdbOpenError),

    /// Errors related to parsing KDBX3 files
    #[error(transparent)]
    Kdbx3(#[from] crate::format::kdbx3::Kdbx3OpenError),

    /// Errors related to parsing KDBX4 files
    #[error(transparent)]
    Kdbx4(#[from] crate::format::kdbx4::Kdbx4OpenError),
}
