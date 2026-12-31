//! Opening and saving with a key kept from before, and an open that can be stopped.
//!
//! Downstream fork addition; see `FORK.md`.

use std::io::Read;

use crate::{
    config::{DatabaseVersion, KdfConfig},
    db::{Database, DatabaseOpenError},
    format::{kdb, kdbx3, kdbx4::sealed},
    DatabaseKey, TransformedKey,
};
#[cfg(feature = "save_kdbx4")]
use crate::{db::DatabaseSaveError, CapturedKdf};

impl Database {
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
            DatabaseVersion::KDB4(_) => sealed::get_kdf_config(&data),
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
                let (db, transformed) = sealed::parse_kdbx4_capturing(data.as_ref(), &key)?;
                Ok((db, Some(transformed)))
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
                sealed::parse_kdbx4_with_transformed_key(data.as_ref(), transformed_key)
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
    /// The XML that the open decrypts is wiped before it returns, whatever it
    /// returns.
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
            let read = std::io::Read::take(&mut *source, super::cancel::CHUNK as u64).read_to_end(&mut data)?;
            if read == 0 {
                break;
            }
        }

        match DatabaseVersion::parse(data.as_ref())? {
            DatabaseVersion::KDB4(_) => {
                sealed::parse_kdbx4_with_transformed_key_cancellable(data.as_ref(), transformed_key, proceed)
            }
            _ => Err(DatabaseOpenError::UnsupportedVersion),
        }
    }
}

#[cfg(feature = "save_kdbx4")]
impl Database {
    /// What is in each attachment, in the order of their IDs. A new file has them in this order.
    pub(crate) fn attachments_in_order(&self) -> Vec<&crate::db::Value<Vec<u8>>> {
        let mut attachments: Vec<_> = self.attachments.values().collect();
        attachments.sort_by_key(|attachment| attachment.id().id());
        attachments
            .into_iter()
            .map(|attachment| &attachment.data)
            .collect()
    }

    /// Like [`Database::save`], but return the KDF material the save minted —
    /// the fresh KDF seed, the post-KDF transformed key derived under it, and
    /// the KDF config both belong to — so a caller can re-cache it for a fast
    /// re-open of the just-saved file and a fast later save via
    /// [`Database::save_with_transformed_key`]. KDBX4 only.
    pub fn save_capturing_key(
        &self,
        destination: &mut dyn std::io::Write,
        key: DatabaseKey,
    ) -> Result<CapturedKdf, DatabaseSaveError> {
        match self.config.version {
            DatabaseVersion::KDB(_) => Err(DatabaseSaveError::UnsupportedVersion(self.config.version.clone())),
            DatabaseVersion::KDB2(_) => Err(DatabaseSaveError::UnsupportedVersion(self.config.version.clone())),
            DatabaseVersion::KDB3(_) => Err(DatabaseSaveError::UnsupportedVersion(self.config.version.clone())),
            DatabaseVersion::KDB4(_) => {
                let (transformed, kdf_seed) = sealed::dump_kdbx4_capturing(self, &key, destination)?;
                Ok(CapturedKdf::from_parts(
                    transformed,
                    kdf_seed,
                    self.config.kdf_config.clone(),
                ))
            }
        }
    }

    /// Save the database reusing a previously-captured KDF seed and
    /// transformed key, skipping the expensive KDF entirely. KDBX4 only.
    ///
    /// Contract: `kdf_seed` and `transformed_key` must come from a prior
    /// [`Database::save_capturing_key`] of this same database, under
    /// credentials that are still current and with a KDF config equal to
    /// `self.config.kdf_config` — violating this writes a file the real
    /// credentials cannot open. Per-save ciphertext freshness is unaffected:
    /// the master seed, outer IV, and inner stream key are still regenerated
    /// on every save.
    pub fn save_with_transformed_key(
        &self,
        destination: &mut dyn std::io::Write,
        kdf_seed: &[u8],
        transformed_key: &TransformedKey,
    ) -> Result<(), DatabaseSaveError> {
        match self.config.version {
            DatabaseVersion::KDB(_) => Err(DatabaseSaveError::UnsupportedVersion(self.config.version.clone())),
            DatabaseVersion::KDB2(_) => Err(DatabaseSaveError::UnsupportedVersion(self.config.version.clone())),
            DatabaseVersion::KDB3(_) => Err(DatabaseSaveError::UnsupportedVersion(self.config.version.clone())),
            DatabaseVersion::KDB4(_) => {
                sealed::dump_kdbx4_with_transformed_key(self, kdf_seed, transformed_key, destination)
            }
        }
    }
}
