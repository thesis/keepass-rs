//! What the feature `sealed` adds: secrets that stay encrypted in memory, and are opened in locked memory.
//!
//! Downstream fork addition; see `FORK.md`.

use std::{convert::TryFrom, sync::Arc};

use sealed_values::{Cipher, OuterCipher, SealedValue, StreamKey};
use zeroize::Zeroizing;

use crate::{
    config::{InnerCipherConfig, OuterCipherConfig},
    crypt::CryptographyError,
    db::{DatabaseOpenError, ValueError},
};
#[cfg(test)]
use shrouded::Expose as _;
#[cfg(feature = "save_kdbx4")]
use {
    crate::db::DatabaseSaveError,
    base64::{engine::general_purpose::STANDARD, Engine as _},
    sealed_values::StreamWriter,
};

mod accessors;
pub(crate) mod cancel;
mod database;
pub(crate) mod read;
pub(crate) mod revealed;
pub(crate) mod transformed_key;
pub(crate) mod value;
pub(crate) mod wiping;
mod zeroed;

#[cfg(feature = "_merge")]
pub(crate) use value::Comparison;

/// Takes the protected values of a file out of its key stream. Call it in the order of the file.
pub(crate) trait InnerCipher {
    /// The value that has these `bytes` in the file. It stays encrypted.
    fn value(&mut self, bytes: Vec<u8>) -> Result<SealedValue, CryptographyError>;

    /// Decrypts a value, or encrypts it: the two are the same for a stream cipher.
    #[cfg(test)]
    fn decrypt(&mut self, value: &[u8]) -> Result<Vec<u8>, CryptographyError>;
}

/// Encrypts the protected values of a new file. Call it in the order of the file.
#[cfg(feature = "save_kdbx4")]
pub(crate) trait InnerEncryptor {
    /// The Base64 text for `value`.
    fn protect(&mut self, value: &SealedValue) -> Result<String, CryptographyError>;
}

impl OuterCipherConfig {
    pub(crate) fn cipher(&self) -> OuterCipher {
        match self {
            OuterCipherConfig::AES256 => OuterCipher::Aes256,
            OuterCipherConfig::Twofish => OuterCipher::Twofish,
            OuterCipherConfig::ChaCha20 => OuterCipher::ChaCha20,
        }
    }
}

impl InnerCipherConfig {
    /// The cipher that a file's key for its protected values is for.
    pub(crate) fn of_key(key: Option<&StreamKey>) -> Self {
        match key.map(StreamKey::cipher) {
            None => InnerCipherConfig::Plain,
            Some(Cipher::Salsa20) => InnerCipherConfig::Salsa20,
            Some(Cipher::ChaCha20) => InnerCipherConfig::ChaCha20,
        }
    }

    pub(crate) fn get_cipher(&self, key: &[u8]) -> Result<Box<dyn InnerCipher>, CryptographyError> {
        let key = self.cipher().map(|cipher| StreamKey::new(cipher, key));
        Ok(Box::new(InnerStream::new(key.transpose()?)))
    }

    /// The cipher, and `None` for [`InnerCipherConfig::Plain`].
    pub(crate) fn cipher(&self) -> Option<Cipher> {
        match self {
            InnerCipherConfig::Plain => None,
            InnerCipherConfig::Salsa20 => Some(Cipher::Salsa20),
            InnerCipherConfig::ChaCha20 => Some(Cipher::ChaCha20),
        }
    }
}

/// The key stream that a file's protected values are encrypted with, and how far into it they are read.
///
/// The values stay encrypted as they are. Each notes where in the stream it starts.
pub(crate) struct InnerStream {
    key: Option<Arc<StreamKey>>,
    at: u64,
}

impl InnerStream {
    /// Without a key, the values in the file are not encrypted.
    pub(crate) fn new(key: Option<StreamKey>) -> Self {
        InnerStream {
            key: key.map(Arc::new),
            at: 0,
        }
    }
}

impl InnerCipher for InnerStream {
    fn value(&mut self, bytes: Vec<u8>) -> Result<SealedValue, CryptographyError> {
        let Some(key) = &self.key else {
            return Ok(SealedValue::seal(&Zeroizing::new(bytes))?);
        };
        let at = self.at;
        self.at = u64::try_from(bytes.len())
            .ok()
            .and_then(|len| at.checked_add(len))
            .ok_or(ValueError::StreamEnd)?;
        Ok(SealedValue::from_file(key, at, bytes))
    }

    #[cfg(test)]
    fn decrypt(&mut self, value: &[u8]) -> Result<Vec<u8>, CryptographyError> {
        Ok(self.value(value.to_vec())?.reveal()?.expose().to_vec())
    }
}

/// What encrypts the protected values of a new file. Without a stream, they are not encrypted.
#[cfg(feature = "save_kdbx4")]
pub(crate) struct Protector<'a>(pub(crate) Option<&'a mut StreamWriter>);

#[cfg(feature = "save_kdbx4")]
impl InnerEncryptor for Protector<'_> {
    fn protect(&mut self, value: &SealedValue) -> Result<String, CryptographyError> {
        use shrouded::Expose as _;
        match &mut self.0 {
            Some(stream) => Ok(STANDARD.encode(stream.append(value)?)),
            None => Ok(STANDARD.encode(value.reveal()?.expose())),
        }
    }
}

impl From<shrouded::ShroudError> for DatabaseOpenError {
    fn from(error: shrouded::ShroudError) -> Self {
        ValueError::Memory(error).into()
    }
}

#[cfg(feature = "save_kdbx4")]
impl From<shrouded::ShroudError> for DatabaseSaveError {
    fn from(error: shrouded::ShroudError) -> Self {
        ValueError::Memory(error).into()
    }
}
