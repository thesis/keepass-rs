//! What differs with the feature `sealed`, under one name for both builds.
//!
//! Downstream fork addition; see `FORK.md`. Code that is the same in both builds uses these names, so
//! that it needs no `cfg` of its own.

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
