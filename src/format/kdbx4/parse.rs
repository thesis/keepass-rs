//! Parse the kdbx4 format

use std::convert::{TryFrom, TryInto};

use byteorder::{ByteOrder, LittleEndian};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    cancel::{wipe, Cancel, Cancelled},
    compression::{gunzip_cancellable, DecompressError},
    config::{CompressionConfig, DatabaseConfig, InnerCipherConfig, KdfConfig, OuterCipherConfig},
    crypt::{
        self,
        ciphers::{decrypt_outer_in_place, Cipher, InPlaceDecryptError},
        SecretKey,
    },
    db::{Database, DatabaseFormatError, DatabaseOpenError, Value},
    format::{
        get_slice,
        hmac_block_stream::{self, BlockStreamError},
        kdbx4::{
            KDBX4OuterHeader, HEADER_COMMENT, HEADER_COMPRESSION_ID, HEADER_ENCRYPTION_IV, HEADER_END,
            HEADER_KDF_PARAMS, HEADER_MASTER_SEED, HEADER_OUTER_ENCRYPTION_ID, HEADER_PUBLIC_CUSTOM_DATA,
            INNER_HEADER_BINARY_ATTACHMENTS, INNER_HEADER_END, INNER_HEADER_RANDOM_STREAM_ID,
            INNER_HEADER_RANDOM_STREAM_KEY,
        },
        variant_dictionary::VariantDictionary,
        DatabaseVersion,
    },
    key::{DatabaseKey, DatabaseKeyError},
    wiping::wipe_stack_after,
};

use super::KDBX4InnerHeader;

/// How the KDBX4 transformed key is obtained when decrypting.
pub(crate) enum Kdbx4KeySource<'a> {
    /// Derive it by running the (expensive) KDF over the composite key.
    Derive(&'a DatabaseKey),
    /// Use a previously-captured transformed key, skipping the KDF entirely.
    Transformed(&'a [u8; 32]),
}

type DecryptedKdbx4 = (
    DatabaseConfig,
    Vec<Value<Vec<u8>>>,
    Box<dyn Cipher>,
    Zeroizing<Vec<u8>>,
);

/// Open, decrypt and parse a KeePass database from a source and key elements
pub(crate) fn parse_kdbx4(data: &[u8], db_key: &DatabaseKey) -> Result<Database, DatabaseOpenError> {
    let (decrypted, _key) = decrypt_kdbx4_inner(data, Kdbx4KeySource::Derive(db_key))?;
    db_from_decrypted(decrypted)
}

/// Like [`parse_kdbx4`], but also return the post-KDF transformed key so the
/// caller can cache it and skip the KDF on a later open of the same on-disk
/// state.
pub(crate) fn parse_kdbx4_capturing(
    data: &[u8],
    db_key: &DatabaseKey,
) -> Result<(Database, SecretKey), DatabaseOpenError> {
    let (decrypted, key) = decrypt_kdbx4_inner(data, Kdbx4KeySource::Derive(db_key))?;
    Ok((db_from_decrypted(decrypted)?, key))
}

/// Open and parse a KDBX4 database using a previously-captured transformed key,
/// skipping the KDF. A stale or wrong key fails the header HMAC and never
/// decrypts.
pub(crate) fn parse_kdbx4_with_transformed_key(
    data: &[u8],
    transformed_key: &[u8; 32],
) -> Result<Database, DatabaseOpenError> {
    let (decrypted, _key) = decrypt_kdbx4_inner(data, Kdbx4KeySource::Transformed(transformed_key))?;
    db_from_decrypted(decrypted)
}

fn db_from_decrypted(decrypted: DecryptedKdbx4) -> Result<Database, DatabaseOpenError> {
    let (config, header_attachments, mut inner_decryptor, xml) = decrypted;

    let mut db = crate::format::xml_db::parse_xml(&xml, &header_attachments, &mut *inner_decryptor)
        .map_err(|e| DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::Xml(e))))?;

    db.config = config;

    Ok(db)
}

/// Like [`parse_kdbx4_with_transformed_key`], but consults `proceed`
/// between bounded pieces of work (see [`crate::cancel`]) and fails with
/// [`DatabaseOpenError::Cancelled`] once it returns false.
///
/// The decrypted payload, the decompressed payload and the inner stream
/// key are wiped before this returns, whatever it returns.
pub(crate) fn parse_kdbx4_with_transformed_key_cancellable(
    data: &[u8],
    transformed_key: &[u8; 32],
    proceed: &dyn Fn() -> bool,
) -> Result<Database, DatabaseOpenError> {
    let cancel = Cancel::new(proceed);
    let result = (|| {
        let (decrypted, _key) =
            decrypt_kdbx4_payload(data, Kdbx4KeySource::Transformed(transformed_key), &cancel)?;
        let Kdbx4Payload {
            config,
            header_attachments,
            mut inner_decryptor,
            payload,
            body_start,
        } = decrypted;
        let mut payload = payload;
        let xml = payload
            .get(body_start..)
            .ok_or(DatabaseOpenError::UnexpectedEof)?;
        let mut db = crate::format::xml_db::parse_xml_cancellable(
            xml,
            header_attachments,
            &mut *inner_decryptor,
            &cancel,
        )
        .map_err(|e| DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::Xml(e))))?;
        wipe(&mut payload, &cancel).map_err(|Cancelled| DatabaseOpenError::Cancelled)?;
        db.config = config;
        Ok(db)
    })();
    if cancel.is_cancelled() {
        return Err(DatabaseOpenError::Cancelled);
    }
    result
}

/// Open and decrypt a KeePass KDBX4 database from a source and key elements
pub(crate) fn decrypt_kdbx4(data: &[u8], db_key: &DatabaseKey) -> Result<DecryptedKdbx4, DatabaseOpenError> {
    Ok(decrypt_kdbx4_inner(data, Kdbx4KeySource::Derive(db_key))?.0)
}

/// Decrypt a KDBX4 database, also returning the 32-byte transformed key used.
///
/// The transformed key is either derived by running the KDF over the composite
/// key, or supplied directly (skipping the KDF), per `key_source`. Everything
/// after the key is obtained — combining it with the master seed, verifying the
/// header HMAC, and decrypting — is identical for both paths, so a supplied
/// wrong key fails the HMAC exactly as a wrong password would.
#[allow(clippy::type_complexity)]
fn decrypt_kdbx4_inner(
    data: &[u8],
    key_source: Kdbx4KeySource<'_>,
) -> Result<(DecryptedKdbx4, SecretKey), DatabaseOpenError> {
    let (decrypted, transformed_key) = decrypt_kdbx4_payload(data, key_source, &Cancel::never())?;

    // after inner header is one XML document
    let xml = decrypted
        .payload
        .get(decrypted.body_start..)
        .ok_or(DatabaseOpenError::UnexpectedEof)?
        .to_vec();
    let xml = Zeroizing::new(xml);

    Ok((
        (
            decrypted.config,
            decrypted.header_attachments,
            decrypted.inner_decryptor,
            xml,
        ),
        transformed_key,
    ))
}

/// A KDBX4 file's payload, decrypted and decompressed, and what parsing
/// its XML needs.
struct Kdbx4Payload {
    config: DatabaseConfig,
    header_attachments: Vec<Value<Vec<u8>>>,
    inner_decryptor: Box<dyn Cipher>,
    /// The inner header and the XML after it, wiped when dropped.
    payload: Zeroizing<Vec<u8>>,
    /// Where the XML starts in `payload`.
    body_start: usize,
}

/// Verify, decrypt and decompress a KDBX4 file's payload, consulting
/// `cancel` before each [`CHUNK`](crate::cancel::CHUNK) of the block
/// stream it checks, of the payload it decrypts, and of the output it
/// decompresses.
fn decrypt_kdbx4_payload(
    data: &[u8],
    key_source: Kdbx4KeySource<'_>,
    cancel: &Cancel<'_>,
) -> Result<(Kdbx4Payload, SecretKey), DatabaseOpenError> {
    wipe_stack_after(|| decrypt_with_key_source(data, key_source, cancel))
}

fn decrypt_with_key_source(
    data: &[u8],
    key_source: Kdbx4KeySource<'_>,
    cancel: &Cancel<'_>,
) -> Result<(Kdbx4Payload, SecretKey), DatabaseOpenError> {
    let version = DatabaseVersion::parse(data)?;

    // parse header
    let (outer_header, inner_header_start) = parse_outer_header(data)
        .map_err(|e| DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::OuterHeader(e))))?;

    // split file into segments:
    //      header_data         - The outer header data
    //      header_sha256       - A Sha256 hash of header_data (for verification of header integrity)
    //      header_hmac         - A HMAC of the header_data (for verification of the key_elements)
    //      hmac_block_stream   - A HMAC-verified block stream of encrypted and compressed blocks
    #[allow(clippy::indexing_slicing)] // inner_header_start is provided by parse_outer_header
    let header_data = &data[0..inner_header_start];

    let header_sha256 = data
        .get(inner_header_start..(inner_header_start + 32))
        .ok_or(DatabaseOpenError::UnexpectedEof)?;

    let header_hmac = data
        .get((inner_header_start + 32)..(inner_header_start + 64))
        .ok_or(DatabaseOpenError::UnexpectedEof)?;

    let hmac_block_stream = data
        .get((inner_header_start + 64)..)
        .ok_or(DatabaseOpenError::UnexpectedEof)?;

    // verify header
    if header_sha256 != crypt::calculate_sha256(&[header_data]).as_slice() {
        return Err(DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(
            Kdbx4OpenError::HeaderHashMismatch,
        )));
    }

    // obtain the 32-byte transformed key — by running the KDF (the expensive
    // step) or from a previously-captured value.
    let transformed_key: SecretKey = match key_source {
        Kdbx4KeySource::Derive(db_key) => {
            #[cfg(feature = "challenge_response")]
            let db_key = db_key.clone().perform_challenge(&outer_header.kdf_seed)?;

            // derive master key from composite key, transform_seed, transform_rounds and master_seed
            let key_elements = db_key.get_key_elements()?;
            let key_elements: Vec<&[u8]> = key_elements.iter().map(|v| &v[..]).collect();
            let composite_key = crypt::derive_sha256(&key_elements);
            outer_header
                .kdf_config
                .get_kdf_seeded(&outer_header.kdf_seed)
                .transform_key(&composite_key)?
        }
        Kdbx4KeySource::Transformed(tk) => {
            let mut key = SecretKey::default();
            key.copy_from_slice(tk);
            key
        }
    };

    let master_key = crypt::derive_sha256(&[outer_header.master_seed.as_ref(), transformed_key.as_slice()]);

    // verify credentials
    let hmac_key = crypt::derive_sha512(&[
        &outer_header.master_seed,
        transformed_key.as_slice(),
        &hmac_block_stream::HMAC_KEY_END,
    ]);
    let header_hmac_key = hmac_block_stream::get_hmac_block_key(u64::MAX, &hmac_key);

    #[allow(clippy::expect_used)] // HMAC block key is always correctly sized, so this can't fail
    if header_hmac
        != crypt::calculate_hmac(&[header_data], &header_hmac_key)
            .expect("HMAC block key always correctly sized")
            .as_slice()
    {
        return Err(DatabaseKeyError::IncorrectKey.into());
    }

    // read encrypted payload from hmac-verified block stream
    let block_data = hmac_block_stream::read_hmac_block_stream(hmac_block_stream, &hmac_key, cancel);
    drop(hmac_key);
    let mut decrypted = Zeroizing::new(block_data.map_err(|e| match e {
        BlockStreamError::Cancelled => DatabaseOpenError::Cancelled,
        e => DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::BlockStream(e))),
    })?);

    // Decrypt and decompress encrypted payload
    let plaintext_len = decrypt_outer_in_place(
        &outer_header.outer_cipher_config,
        &master_key,
        &outer_header.outer_iv,
        &mut decrypted,
        cancel,
    );
    drop(master_key);
    let plaintext_len = plaintext_len.map_err(|e| match e {
        InPlaceDecryptError::Cryptography(e) => DatabaseOpenError::Cryptography(e),
        InPlaceDecryptError::Cancelled => DatabaseOpenError::Cancelled,
    })?;
    decrypted.truncate(plaintext_len);

    let mut payload = match outer_header.compression_config {
        CompressionConfig::None => decrypted,
        CompressionConfig::GZip => {
            let payload = gunzip_cancellable(&decrypted, cancel).map_err(|e| match e {
                DecompressError::Io(e) => DatabaseOpenError::Io(e),
                DecompressError::Cancelled => DatabaseOpenError::Cancelled,
            })?;
            wipe(&mut decrypted, cancel).map_err(|Cancelled| DatabaseOpenError::Cancelled)?;
            payload
        }
    };

    // KDBX4 has inner header, too - parse it
    let (header_attachments, mut inner_header, body_start) = parse_inner_header(&mut payload, cancel)
        .map_err(|e| DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::InnerHeader(e))))?;

    // initialize the inner decryptor
    let inner_decryptor = inner_header
        .inner_random_stream
        .get_cipher(&inner_header.inner_random_stream_key);
    inner_header.inner_random_stream_key.zeroize();
    let inner_decryptor = inner_decryptor?;

    let config = DatabaseConfig {
        version,
        outer_cipher_config: outer_header.outer_cipher_config,
        compression_config: outer_header.compression_config,
        inner_cipher_config: inner_header.inner_random_stream,
        kdf_config: outer_header.kdf_config,
        public_custom_data: outer_header.public_custom_data,
    };

    Ok((
        Kdbx4Payload {
            config,
            header_attachments,
            inner_decryptor,
            payload,
            body_start,
        },
        transformed_key,
    ))
}

/// Read the KDF parameters from the outer header, without a key.
pub(crate) fn get_kdf_config(data: &[u8]) -> Result<KdfConfig, DatabaseOpenError> {
    let (outer_header, _) = parse_outer_header(data)
        .map_err(|e| DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::OuterHeader(e))))?;
    Ok(outer_header.kdf_config)
}

fn parse_outer_header(data: &[u8]) -> Result<(KDBX4OuterHeader, usize), Kdbx4OuterHeaderError> {
    // skip over the version header
    let mut pos = DatabaseVersion::get_version_header_size();

    let mut outer_cipher: Option<OuterCipherConfig> = None;
    let mut compression_config: Option<CompressionConfig> = None;
    let mut master_seed: Option<Vec<u8>> = None;
    let mut outer_iv: Option<Vec<u8>> = None;
    let mut kdf_config: Option<KdfConfig> = None;
    let mut kdf_seed: Option<Vec<u8>> = None;
    let mut public_custom_data: Option<VariantDictionary> = None;

    // parse header
    loop {
        // parse header blocks.
        //
        // every block is a triplet of (3 + entry_length) bytes with this structure:
        //
        // (
        //   entry_type: u8,                        // a numeric entry type identifier
        //   entry_length: u32,                     // length of the entry buffer
        //   entry_buffer: [u8; entry_length]       // the entry buffer
        // )

        let entry_type = data.get(pos).ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;
        let entry_length = data
            .get(pos + 1..(pos + 5))
            .ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;

        let entry_length: usize = LittleEndian::read_u32(entry_length) as usize;

        let entry_buffer =
            get_slice(data, pos + 5, entry_length).ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;

        pos += 5 + entry_length;

        match *entry_type {
            HEADER_END => {
                break;
            }

            HEADER_COMMENT => {}

            HEADER_OUTER_ENCRYPTION_ID => {
                outer_cipher = Some(OuterCipherConfig::try_from(entry_buffer)?);
            }

            HEADER_COMPRESSION_ID => {
                let compression_id = entry_buffer
                    .get(..4)
                    .ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;
                compression_config = Some(CompressionConfig::try_from(LittleEndian::read_u32(
                    compression_id,
                ))?);
            }

            HEADER_MASTER_SEED => master_seed = Some(entry_buffer.to_vec()),

            HEADER_ENCRYPTION_IV => outer_iv = Some(entry_buffer.to_vec()),

            HEADER_KDF_PARAMS => {
                let vd =
                    VariantDictionary::parse(entry_buffer).map_err(Kdbx4OuterHeaderError::ParseKdfConfig)?;

                let (kconf, kseed) = vd.try_into()?;
                kdf_config = Some(kconf);
                kdf_seed = Some(kseed)
            }

            HEADER_PUBLIC_CUSTOM_DATA => {
                let vd =
                    VariantDictionary::parse(entry_buffer).map_err(Kdbx4OuterHeaderError::ParseCustomData)?;

                public_custom_data = Some(vd)
            }

            _ => return Err(Kdbx4OuterHeaderError::InvalidEntry(*entry_type)),
        };
    }

    // at this point, the header needs to be fully defined - unwrap options and return errors if
    // something is missing

    fn get_or_err<T>(v: Option<T>, err: &'static str) -> Result<T, Kdbx4OuterHeaderError> {
        v.ok_or(Kdbx4OuterHeaderError::Incomplete(err))
    }

    let outer_cipher_config = get_or_err(outer_cipher, "Outer Cipher ID")?;
    let compression_config = get_or_err(compression_config, "Compression ID")?;
    let master_seed = get_or_err(master_seed, "Master seed")?;
    let outer_iv = get_or_err(outer_iv, "Outer IV")?;
    let kdf_config = get_or_err(kdf_config, "Key Derivation Function Parameters")?;
    let kdf_seed = get_or_err(kdf_seed, "Key Derivation Function Seed")?;

    Ok((
        KDBX4OuterHeader {
            outer_cipher_config,
            compression_config,
            master_seed,
            outer_iv,
            kdf_config,
            kdf_seed,
            public_custom_data,
        },
        pos,
    ))
}

/// Errors that can occur while parsing the KDBX4 outer header
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Kdbx4OuterHeaderError {
    /// The file ended unexpectedly while parsing the outer header
    #[error("Unexpected end of file while parsing outer header")]
    UnexpectedEof,

    /// Errors related to the outer cipher configuration
    #[error(transparent)]
    OuterCipherConfig(#[from] crate::config::OuterCipherConfigError),

    /// Errors related to the compression configuration
    #[error(transparent)]
    CompressionConfig(#[from] crate::config::CompressionConfigError),

    /// Errors related to parsing the key derivation function configuration
    #[error("error parsing KDF config: {0}")]
    ParseKdfConfig(#[source] crate::format::variant_dictionary::VariantDictionaryError),

    /// Errors related to parsing the public custom data
    #[error("error parsing public custom data: {0}")]
    ParseCustomData(#[source] crate::format::variant_dictionary::VariantDictionaryError),

    /// Errors related to the key derivation function configuration
    #[error(transparent)]
    KdfConfig(#[from] crate::config::KdfConfigError),

    /// The outer header contains an entry with an unrecognized or invalid entry type identifier
    #[error("Invalid outer header entry: {0}")]
    InvalidEntry(u8),

    /// The outer header is missing a required field
    #[error("Outer header incomplete - missing {0}")]
    Incomplete(&'static str),
}

/// Parse the inner header at the start of `data`. The inner stream key moves out of `data`: its bytes
/// there are zeroed, since the XML beside it holds the values it opens.
#[allow(clippy::type_complexity)]
fn parse_inner_header(
    data: &mut [u8],
    cancel: &Cancel<'_>,
) -> Result<(Vec<Value<Vec<u8>>>, KDBX4InnerHeader, usize), Kdbx4InnerHeaderError> {
    let mut pos = 0;

    let mut inner_random_stream = None;
    let mut inner_random_stream_key = None;
    let mut header_attachments = Vec::new();

    loop {
        // Before each field, as an attachment can be large.
        cancel
            .checkpoint()
            .map_err(|_| Kdbx4InnerHeaderError::Cancelled)?;

        let entry_type = *data.get(pos).ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;

        let entry_length = data
            .get(pos + 1..(pos + 5))
            .ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;
        let entry_length: usize = LittleEndian::read_u32(entry_length) as usize;

        let entry_buffer =
            get_slice(data, pos + 5, entry_length).ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;

        pos += 5 + entry_length;

        match entry_type {
            INNER_HEADER_END => break,

            INNER_HEADER_RANDOM_STREAM_ID => {
                let stream_id = entry_buffer
                    .get(..4)
                    .ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;
                inner_random_stream = Some(InnerCipherConfig::try_from(LittleEndian::read_u32(stream_id))?);
            }

            INNER_HEADER_RANDOM_STREAM_KEY => {
                inner_random_stream_key = Some(Zeroizing::new(entry_buffer.to_vec()));
                if let Some(entry_buffer) = data.get_mut(pos - entry_length..pos) {
                    entry_buffer.zeroize();
                }
            }

            #[allow(clippy::indexing_slicing)] // we check entry buffer length at the beginning of the block
            INNER_HEADER_BINARY_ATTACHMENTS => {
                if entry_buffer.is_empty() {
                    return Err(Kdbx4InnerHeaderError::UnexpectedEof);
                }

                let flags = entry_buffer[0];
                // Copied a chunk at a time, as an attachment can be large.
                let mut copy = Zeroizing::new(Vec::with_capacity(entry_buffer.len() - 1));
                for piece in entry_buffer[1..].chunks(crate::cancel::CHUNK) {
                    cancel
                        .checkpoint()
                        .map_err(|_| Kdbx4InnerHeaderError::Cancelled)?;
                    copy.extend_from_slice(piece);
                }
                let data = std::mem::take(&mut *copy);

                let protected = flags & 0x01 != 0;

                let data = if protected {
                    Value::protected(data)
                } else {
                    Value::unprotected(data)
                };

                header_attachments.push(data);
            }

            _ => {
                return Err(Kdbx4InnerHeaderError::InvalidEntry(entry_type));
            }
        }
    }

    fn get_or_err<T>(v: Option<T>, err: &'static str) -> Result<T, Kdbx4InnerHeaderError> {
        v.ok_or(Kdbx4InnerHeaderError::Incomplete(err))
    }

    let inner_random_stream = get_or_err(inner_random_stream, "Inner random stream")?;
    let inner_random_stream_key = get_or_err(inner_random_stream_key, "Inner random stream key")?;

    let inner_header = KDBX4InnerHeader {
        inner_random_stream,
        inner_random_stream_key,
    };

    Ok((header_attachments, inner_header, pos))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn short_inner_random_stream_id() {
        for len in 0..4 {
            let mut header = vec![INNER_HEADER_RANDOM_STREAM_ID];
            header.extend_from_slice(&(len as u32).to_le_bytes());
            header.extend_from_slice(&[0u8; 4][..len]);

            assert!(matches!(
                parse_inner_header(&mut header, &Cancel::never()),
                Err(Kdbx4InnerHeaderError::UnexpectedEof)
            ));
        }
    }

    #[test]
    fn inner_stream_key_moves_out_of_the_payload() {
        let entry = |entry_type: u8, content: &[u8]| {
            let mut entry = vec![entry_type];
            entry.extend_from_slice(&(content.len() as u32).to_le_bytes());
            entry.extend_from_slice(content);
            entry
        };
        // The key is also in the first of two key entries, of which the last counts.
        let payload = |first: &[u8], last: &[u8]| {
            [
                entry(INNER_HEADER_RANDOM_STREAM_KEY, first),
                entry(INNER_HEADER_RANDOM_STREAM_ID, &3u32.to_le_bytes()),
                entry(INNER_HEADER_RANDOM_STREAM_KEY, last),
                entry(INNER_HEADER_BINARY_ATTACHMENTS, b"\0attachment"),
                entry(INNER_HEADER_END, b""),
                b"<KeePassFile>".to_vec(),
            ]
            .concat()
        };

        let mut data = payload(&[7; 64], &[9; 32]);
        let (attachments, header, body_start) = parse_inner_header(&mut data, &Cancel::never()).unwrap();

        assert_eq!(*header.inner_random_stream_key, [9; 32]);
        assert_eq!(attachments, [Value::unprotected(b"attachment".to_vec())]);
        assert_eq!(&data[body_start..], b"<KeePassFile>");
        assert_eq!(data, payload(&[0; 64], &[0; 32]));
    }

    #[test]
    fn inner_header_entry_longer_than_the_payload() {
        let mut header = vec![INNER_HEADER_BINARY_ATTACHMENTS];
        header.extend_from_slice(&u32::MAX.to_le_bytes());
        header.extend_from_slice(&[0u8; 16]);

        assert!(matches!(
            parse_inner_header(&mut header, &Cancel::never()),
            Err(Kdbx4InnerHeaderError::UnexpectedEof)
        ));
    }
}

/// Errors that can occur while parsing the KDBX4 inner header
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Kdbx4InnerHeaderError {
    /// Errors related to the inner cipher configuration
    #[error(transparent)]
    InnerCipherConfig(#[from] crate::config::InnerCipherConfigError),

    /// Encountered an invalid header entry
    #[error("Invalid inner header entry: {0}")]
    InvalidEntry(u8),

    /// The inner header is missing a required field
    #[error("Inner header incomplete - missing {0}")]
    Incomplete(&'static str),

    /// The file ended unexpectedly while parsing the inner header
    #[error("Unexpected end of file while parsing inner header")]
    UnexpectedEof,

    /// The caller cancelled the open while the inner header was being read
    #[error("Cancelled while parsing inner header")]
    Cancelled,
}

/// Errors that can occur while parsing a KDBX4 database
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Kdbx4OpenError {
    /// Errors related to XML parsing of the inner database
    #[error(transparent)]
    Xml(#[from] crate::format::xml_db::ParseXmlError),

    /// Errors related to parsing the outer header of the KDBX4 file
    #[error(transparent)]
    OuterHeader(#[from] Kdbx4OuterHeaderError),

    /// Errors related to parsing the inner header of the KDBX4 file
    #[error(transparent)]
    InnerHeader(#[from] Kdbx4InnerHeaderError),

    /// The SHA256 hash of the outer header did not match the expected value, indicating that the
    /// header may be corrupted or tampered with.
    #[error("Header hash mismatch - the header may be corrupted")]
    HeaderHashMismatch,

    /// Errors related to the HMAC-verified block stream of the KDBX4 file
    #[error(transparent)]
    BlockStream(#[from] hmac_block_stream::BlockStreamError),
}
