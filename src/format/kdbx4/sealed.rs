//! Reads and writes KDBX4 with `sealed-values`: keys, protected values and what they are decrypted
//! from stay in locked memory.
//!
//! Downstream fork addition; see `FORK.md`. It takes the place of `decrypt_kdbx4`, `parse_kdbx4` and
//! `dump_kdbx4` in parse.rs and dump.rs. The outer header is still read and written there.

use sealed_values::{Attachment, Encoding, FileKeys, Payload};
use zeroize::Zeroizing;

use super::{parse::parse_outer_header, KDBX4OuterHeader, Kdbx4InnerHeaderError, Kdbx4OpenError};
use crate::{
    config::{CompressionConfig, DatabaseConfig, InnerCipherConfig, InnerCipherConfigError, KdfConfig},
    crypt::{self, CryptographyError},
    db::{Database, DatabaseFormatError, DatabaseOpenError, Value, ValueError},
    format::{hmac_block_stream::BlockStreamError, xml_db::deferred::parse_xml_cancellable, DatabaseVersion},
    key::{DatabaseKey, DatabaseKeyError},
    sealed::{
        cancel::{wipe, Cancel, Cancelled},
        read::refused_memory,
        InnerCipher, InnerStream,
    },
    TransformedKey,
};
#[cfg(feature = "save_kdbx4")]
use crate::{db::DatabaseSaveError, format::xml_db::deferred::to_xml, sealed::Protector};
#[cfg(feature = "save_kdbx4")]
use sealed_values::{NewAttachment, PayloadWriter};
#[cfg(feature = "save_kdbx4")]
use std::io::Write;

/// Open, decrypt and parse a KeePass database from a source and key elements
pub(crate) fn parse_kdbx4(data: &[u8], db_key: &DatabaseKey) -> Result<Database, DatabaseOpenError> {
    Ok(parse_kdbx4_capturing(data, db_key)?.0)
}

/// Like [`parse_kdbx4`], but also return the post-KDF transformed key so the
/// caller can cache it and skip the KDF on a later open of the same on-disk
/// state.
pub(crate) fn parse_kdbx4_capturing(
    data: &[u8],
    db_key: &DatabaseKey,
) -> Result<(Database, TransformedKey), DatabaseOpenError> {
    let file = Kdbx4File::parse(data)?;
    let key = file.derive_key(db_key)?;
    Ok((file.open(&key, &Cancel::never())?, key))
}

/// Open and parse a KDBX4 database using a previously-captured transformed key,
/// skipping the KDF. A stale or wrong key fails the header HMAC and never
/// decrypts.
pub(crate) fn parse_kdbx4_with_transformed_key(
    data: &[u8],
    transformed_key: &TransformedKey,
) -> Result<Database, DatabaseOpenError> {
    Kdbx4File::parse(data)?.open(transformed_key, &Cancel::never())
}

/// Like [`parse_kdbx4_with_transformed_key`], but consults `proceed`
/// between bounded pieces of work (see [`crate::cancel`]) and fails with
/// [`DatabaseOpenError::Cancelled`] once it returns false.
pub(crate) fn parse_kdbx4_with_transformed_key_cancellable(
    data: &[u8],
    transformed_key: &TransformedKey,
    proceed: &dyn Fn() -> bool,
) -> Result<Database, DatabaseOpenError> {
    let cancel = Cancel::new(proceed);
    let result = Kdbx4File::parse(data).and_then(|file| file.open(transformed_key, &cancel));
    if cancel.is_cancelled() {
        return Err(DatabaseOpenError::Cancelled);
    }
    result
}

/// Open and decrypt a KDBX4 database. The protected values in its XML are still encrypted.
#[allow(clippy::type_complexity)]
pub(crate) fn decrypt_kdbx4(
    data: &[u8],
    db_key: &DatabaseKey,
) -> Result<(DatabaseConfig, Vec<Value<Vec<u8>>>, Box<dyn InnerCipher>, Vec<u8>), DatabaseOpenError> {
    let file = Kdbx4File::parse(data)?;
    let key = file.derive_key(db_key)?;
    let payload = file.decrypt(&key, &Cancel::never())?;
    let (config, attachments, stream, mut xml) = file.contents(payload);
    Ok((config, attachments, Box::new(stream), std::mem::take(&mut *xml)))
}

/// A KDBX4 file with a header that is not damaged. Nothing has checked the key or decrypted it.
struct Kdbx4File<'a> {
    version: DatabaseVersion,
    header: KDBX4OuterHeader,
    header_data: &'a [u8],
    header_hmac: &'a [u8],
    /// The encrypted payload, in blocks that each have an HMAC.
    blocks: &'a [u8],
}

impl<'a> Kdbx4File<'a> {
    fn parse(data: &'a [u8]) -> Result<Self, DatabaseOpenError> {
        let version = DatabaseVersion::parse(data)?;

        // parse header
        let (header, header_end) = parse_outer_header(data).map_err(|e| {
            DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::OuterHeader(e)))
        })?;

        // split file into segments:
        //      header_data         - The outer header data
        //      header_sha256       - A Sha256 hash of header_data (for verification of header integrity)
        //      header_hmac         - A HMAC of the header_data (for verification of the key_elements)
        //      blocks              - A HMAC-verified block stream of encrypted and compressed blocks
        #[allow(clippy::indexing_slicing)] // header_end is provided by parse_outer_header
        let header_data = &data[0..header_end];
        let header_sha256 = data
            .get(header_end..(header_end + 32))
            .ok_or(DatabaseOpenError::UnexpectedEof)?;
        let header_hmac = data
            .get((header_end + 32)..(header_end + 64))
            .ok_or(DatabaseOpenError::UnexpectedEof)?;
        let blocks = data
            .get((header_end + 64)..)
            .ok_or(DatabaseOpenError::UnexpectedEof)?;

        // verify header
        if header_sha256 != crypt::calculate_sha256(&[header_data]).as_slice() {
            return Err(DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(
                Kdbx4OpenError::HeaderHashMismatch,
            )));
        }

        Ok(Kdbx4File {
            version,
            header,
            header_data,
            header_hmac,
            blocks,
        })
    }

    fn derive_key(&self, db_key: &DatabaseKey) -> Result<TransformedKey, DatabaseOpenError> {
        TransformedKey::derive(db_key, &self.header.kdf_config, &self.header.kdf_seed)
    }

    /// Check the key, then decrypt and decompress the payload. It asks `cancel` before each megabyte.
    fn decrypt(&self, key: &TransformedKey, cancel: &Cancel<'_>) -> Result<Payload, DatabaseOpenError> {
        let go_on = || cancel.checkpoint().is_ok();
        let keys = FileKeys::new(&self.header.master_seed, key.as_bytes())?;
        if !keys.check_header(self.header_data, self.header_hmac)? {
            return Err(DatabaseKeyError::IncorrectKey.into());
        }
        let blocks = keys.read_blocks(self.blocks, &go_on).map_err(payload_error)?;
        let encoding = Encoding {
            cipher: self.header.outer_cipher_config.cipher(),
            iv: &self.header.outer_iv,
            gzip: self.header.compression_config == CompressionConfig::GZip,
        };
        keys.read_payload(encoding, &blocks, &go_on)
            .map_err(payload_error)
    }

    /// The parts of the database, without the attachments in the XML.
    #[allow(clippy::type_complexity)]
    fn contents(
        self,
        payload: Payload,
    ) -> (
        DatabaseConfig,
        Vec<Value<Vec<u8>>>,
        InnerStream,
        Zeroizing<Vec<u8>>,
    ) {
        let config = DatabaseConfig {
            version: self.version,
            outer_cipher_config: self.header.outer_cipher_config,
            compression_config: self.header.compression_config,
            inner_cipher_config: InnerCipherConfig::of_key(payload.key.as_ref()),
            kdf_config: self.header.kdf_config,
            public_custom_data: self.header.public_custom_data,
        };
        let attachments = payload
            .attachments
            .into_iter()
            .map(|attachment| match attachment {
                Attachment::Plain(data) => Value::unprotected(data),
                Attachment::Sealed(data) => Value::Protected(data),
            });
        (
            config,
            attachments.collect(),
            InnerStream::new(payload.key),
            payload.xml,
        )
    }

    fn open(self, key: &TransformedKey, cancel: &Cancel<'_>) -> Result<Database, DatabaseOpenError> {
        let payload = self.decrypt(key, cancel)?;
        let (config, attachments, mut stream, mut xml) = self.contents(payload);

        let mut db = parse_xml_cancellable(&xml, attachments, &mut stream, cancel)
            .map_err(|e| DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::Xml(e))))
            .map_err(refused_memory)?;
        wipe(&mut xml, cancel).map_err(|Cancelled| DatabaseOpenError::Cancelled)?;

        db.config = config;
        Ok(db)
    }
}

/// An error of the block stream or of what is in it.
fn payload_error(error: ValueError) -> DatabaseOpenError {
    let format = match error {
        ValueError::Cancelled => return DatabaseOpenError::Cancelled,
        ValueError::Iv => return CryptographyError::from(cipher::InvalidLength).into(),
        ValueError::Padding => return CryptographyError::from(cipher::block_padding::Error).into(),
        ValueError::Gzip => {
            return std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid gzip stream").into()
        }
        ValueError::Truncated => BlockStreamError::Eof.into(),
        ValueError::BlockMac(block_index) => BlockStreamError::BlockHashMismatch { block_index }.into(),
        ValueError::InnerHeader => Kdbx4InnerHeaderError::Invalid.into(),
        ValueError::InnerCipher(id) => {
            Kdbx4InnerHeaderError::from(InnerCipherConfigError::InvalidInnerCipherID { cid: id }).into()
        }
        error => return DatabaseOpenError::SecureMemory(error),
    };
    DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(format))
}

/// Read the KDF parameters from the outer header, without a key.
pub(crate) fn get_kdf_config(data: &[u8]) -> Result<KdfConfig, DatabaseOpenError> {
    let (outer_header, _) = parse_outer_header(data)
        .map_err(|e| DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::OuterHeader(e))))?;
    Ok(outer_header.kdf_config)
}

/// Dump a KeePass database using the key elements
#[cfg(feature = "save_kdbx4")]
pub fn dump_kdbx4(
    db: &Database,
    db_key: &DatabaseKey,
    writer: &mut dyn Write,
) -> Result<(), DatabaseSaveError> {
    dump_kdbx4_capturing(db, db_key, writer).map(|_key_and_seed| ())
}

/// Like [`dump_kdbx4`], but return the post-KDF transformed key and the fresh
/// KDF seed it was derived under, so a caller can re-cache the pair — for a
/// fast re-open of the just-saved file, and for a fast later save via
/// [`dump_kdbx4_with_transformed_key`].
///
/// The seed is not a secret (it is written unencrypted into the outer header
/// this function just dumped); it is returned so the caller can pair it with
/// the key.
#[cfg(feature = "save_kdbx4")]
pub fn dump_kdbx4_capturing(
    db: &Database,
    db_key: &DatabaseKey,
    writer: &mut dyn Write,
) -> Result<(TransformedKey, Vec<u8>), DatabaseSaveError> {
    check_version(db)?;
    let mut kdf_seed = vec![0; db.config.kdf_config.seed_size()];
    getrandom::fill(&mut kdf_seed)?;
    let key = TransformedKey::derive::<DatabaseSaveError>(db_key, &db.config.kdf_config, &kdf_seed)?;
    write_file(db, &kdf_seed, &key, writer)?;
    Ok((key, kdf_seed))
}

/// Dump a KeePass database reusing a previously-captured KDF seed and
/// transformed key, skipping the KDF entirely.
///
/// The pair must come from a prior capturing dump of this same database under
/// still-current credentials and an unchanged KDF config — otherwise the
/// written file cannot be opened with the real credentials. Per-save
/// ciphertext freshness is unaffected: the master seed, outer IV, and inner
/// stream key are still regenerated on every dump.
#[cfg(feature = "save_kdbx4")]
pub fn dump_kdbx4_with_transformed_key(
    db: &Database,
    kdf_seed: &[u8],
    transformed_key: &TransformedKey,
    writer: &mut dyn Write,
) -> Result<(), DatabaseSaveError> {
    check_version(db)?;
    let expected = db.config.kdf_config.seed_size();
    if kdf_seed.len() != expected {
        return Err(DatabaseSaveError::InvalidKdfSeed {
            expected,
            actual: kdf_seed.len(),
        });
    }

    // This skips the challenge-response step too: the challenge input is the
    // KDF seed, and a reused key was captured under this same seed, so it
    // already embodies the response.
    write_file(db, kdf_seed, transformed_key, writer)
}

#[cfg(feature = "save_kdbx4")]
fn check_version(db: &Database) -> Result<(), DatabaseSaveError> {
    if db.config.version != crate::CURRENT_TARGET_DATABASE_VERSION {
        return Err(DatabaseSaveError::UnsupportedVersion(db.config.version.clone()));
    }
    Ok(())
}

/// Shared dump body: write the database under the given KDF seed and the key
/// derived with it. `PayloadWriter` generates the fresh per-save randomness
/// (master seed, outer IV, inner stream key), on every path.
///
/// Nothing is written to `writer` before the whole file is ready.
#[cfg(feature = "save_kdbx4")]
fn write_file(
    db: &Database,
    kdf_seed: &[u8],
    transformed_key: &TransformedKey,
    writer: &mut dyn Write,
) -> Result<(), DatabaseSaveError> {
    let mut payload = PayloadWriter::new(
        transformed_key.as_bytes(),
        db.config.outer_cipher_config.cipher(),
        db.config.inner_cipher_config.cipher(),
    )?;

    // dump the outer header - need to buffer so that SHA256 can be computed
    let mut header_data = Vec::new();

    db.config.version.dump(&mut header_data)?;

    KDBX4OuterHeader {
        outer_cipher_config: db.config.outer_cipher_config.clone(),
        compression_config: db.config.compression_config.clone(),
        master_seed: payload.seed().to_vec(),
        outer_iv: payload.iv().to_vec(),
        kdf_config: db.config.kdf_config.clone(),
        kdf_seed: kdf_seed.to_vec(),
        public_custom_data: db.config.public_custom_data.clone(),
    }
    .dump(&mut header_data)?;

    let header_sha256 = crypt::calculate_sha256(&[&header_data]);
    let header_hmac = payload.header_mac(&header_data)?;

    // convert database to XML and header attachments
    let xml = to_xml(db, &mut Protector(payload.stream()))?;
    let attachments: Vec<_> = db
        .attachments_in_order()
        .into_iter()
        .map(|data| match data {
            Value::Unprotected(data) => NewAttachment::Plain(data),
            Value::Protected(data) => NewAttachment::Sealed(data),
        })
        .collect();

    let gzip = db.config.compression_config == CompressionConfig::GZip;
    let blocks = payload.write(gzip, &attachments, &xml)?;

    // write out header, header hash and HMAC, and the payload
    for part in [&header_data[..], &header_sha256, &header_hmac, &blocks] {
        writer.write_all(part)?;
    }
    Ok(())
}
