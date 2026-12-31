//! What differs with the feature `sealed`, under one name for both builds.
//!
//! Downstream fork addition; see `FORK.md`. Code that is the same in both builds uses these names, so
//! that it needs no `cfg` of its own.

use std::io::{self, Read};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use zeroize::Zeroizing;

use crate::{crypt::CryptographyError, db::Value};

/// What decrypts the protected values of a file that is read.
#[cfg(not(feature = "sealed"))]
pub(crate) use crate::crypt::ciphers::Cipher as InnerCipher;
/// What encrypts the protected values of a file that is written.
#[cfg(all(feature = "save_kdbx4", not(feature = "sealed")))]
pub(crate) use crate::crypt::ciphers::Cipher as InnerEncryptor;

#[cfg(all(feature = "sealed", feature = "save_kdbx4"))]
pub(crate) use crate::sealed::InnerEncryptor;
#[cfg(feature = "sealed")]
pub(crate) use crate::{
    format::xml_db::deferred::ProtectedValues,
    sealed::{read::*, InnerCipher},
};

/// Without `sealed`, the values are in the document that serde reads.
#[cfg(not(feature = "sealed"))]
pub(crate) struct ProtectedValues;

/// The functions that read a file.
#[cfg(not(feature = "sealed"))]
pub(crate) use crate::format::{
    kdb::parse_kdb,
    kdbx3::{decrypt_kdbx3, parse_kdbx3},
    kdbx4::{decrypt_kdbx4, parse_kdbx4},
};

/// A new protected value.
#[cfg(not(feature = "sealed"))]
pub(crate) fn protected<T: zeroize::Zeroize>(data: impl Into<T>) -> Result<Value<T>, CryptographyError> {
    Ok(Value::protected(data))
}

/// A new protected value.
#[cfg(feature = "sealed")]
pub(crate) fn protected<T>(data: impl Into<T>) -> Result<Value<T>, CryptographyError>
where
    T: zeroize::Zeroize + std::ops::Deref,
    T::Target: crate::db::Secret,
{
    Ok(Value::seal(data)?)
}

// The parts of `key` that would leave copies of a key file in freed memory. They are the same in both
// builds: a buffer that grows, or a decoder that fails, drops what it has.

/// What `reader` has, in one buffer that never moved without a wipe.
pub(crate) fn read_to_end(reader: &mut dyn Read) -> io::Result<Vec<u8>> {
    let mut data = Zeroizing::new(Vec::new());
    let mut chunk = Zeroizing::new([0; 4096]);
    loop {
        let read = match reader.read(&mut chunk[..]) {
            Ok(0) => return Ok(std::mem::take(&mut *data)),
            Ok(read) => read,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if data.capacity() - data.len() < read {
            let mut grown = Zeroizing::new(Vec::with_capacity(2 * data.capacity() + read));
            grown.extend_from_slice(&data);
            data = grown;
        }
        data.extend_from_slice(chunk.get(..read).unwrap_or_default());
    }
}

pub(crate) fn without_spaces(text: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(text.len()));
    out.extend(text.chars().filter(|c| !" \n\t\r".contains(*c)));
    out
}

pub(crate) fn decode_hex(text: impl AsRef<[u8]>) -> Result<Vec<u8>, hex::FromHexError> {
    let mut out = Zeroizing::new(vec![0; text.as_ref().len() / 2]);
    hex::decode_to_slice(text, &mut out)?;
    Ok(std::mem::take(&mut *out))
}

pub(crate) fn decode_base64(text: &[u8]) -> Result<Vec<u8>, base64::DecodeSliceError> {
    let mut out = Zeroizing::new(vec![0; base64::decoded_len_estimate(text.len())]);
    let len = STANDARD.decode_slice(text, &mut out)?;
    out.truncate(len);
    Ok(std::mem::take(&mut *out))
}
