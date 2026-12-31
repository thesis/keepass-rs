use std::{cell::Cell, fmt::Display, ops::Deref};

use sealed_values::SealedValue;
use zeroize::{Zeroize, Zeroizing};

use crate::db::{Revealed, Secret, ValueError};

/// Value in an [Entry][crate::db::Entry]'s fields or an [Attachment][crate::db::Attachment]'s data
///
/// Can be either unprotected or protected. A protected value stays encrypted in memory, and
/// [`reveal`](Value::reveal) opens it. That needs locked memory, so it can fail.
#[derive(Debug, Clone)]
pub enum Value<T: Zeroize> {
    /// unprotected data
    Unprotected(T),

    /// protected data, encrypted
    Protected(SealedValue),
}

impl<T: Zeroize + Display> std::fmt::Display for Value<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Value::Unprotected(data) => write!(f, "{}", data),
            Value::Protected(_) => write!(f, "[redacted]"),
        }
    }
}

impl<T: Zeroize + Default> Default for Value<T> {
    fn default() -> Self {
        Value::Unprotected(Default::default())
    }
}

impl<T: Zeroize> Value<T> {
    /// Create a new unprotected value
    pub fn unprotected(data: impl Into<T>) -> Self {
        Value::Unprotected(data.into())
    }

    /// Returns true if the value is protected (either PBytes or PString)
    pub fn is_protected(&self) -> bool {
        matches!(self, Value::Protected(_))
    }

    /// Returns the data of an unprotected value, and `None` for a protected one
    pub fn plain(&self) -> Option<&T> {
        match self {
            Value::Unprotected(data) => Some(data),
            Value::Protected(_) => None,
        }
    }
}

impl<T> Value<T>
where
    T: Zeroize + Deref,
    T::Target: Secret,
{
    /// Create a new protected value. This encrypts `data`, and wipes it.
    ///
    /// If `data` is a reference, the caller still has the original.
    pub fn seal(data: impl Into<T>) -> Result<Self, ValueError> {
        let data = Zeroizing::new(data.into());
        let contents: &T = &data;
        SealedValue::seal(contents.deref().bytes()).map(Value::Protected)
    }

    /// Returns the contents of the value, and opens it for that if it is protected
    ///
    /// Bytes in a protected text that are not UTF-8 read as replacement characters.
    pub fn reveal(&self) -> Result<Revealed<'_, T::Target>, ValueError> {
        match self {
            Value::Unprotected(data) => Ok(Revealed::plain(data)),
            Value::Protected(data) => Revealed::open(data),
        }
    }

    /// Returns the length of the contents in bytes, without opening the value
    pub fn len(&self) -> usize {
        match self {
            Value::Unprotected(data) => data.deref().bytes().len(),
            Value::Protected(data) => data.len(),
        }
    }

    /// Returns true if the value is empty, without opening it
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<T: Zeroize + PartialEq> Value<T> {
    /// Returns true if both values have the same data, and both are protected or neither is
    pub fn is_same(&self, other: &Self) -> Result<bool, ValueError> {
        match (self, other) {
            (Value::Unprotected(a), Value::Unprotected(b)) => Ok(a == b),
            (Value::Protected(a), Value::Protected(b)) => a.is_same(b),
            _ => Ok(false),
        }
    }
}

/// Compares as [`is_same`](Value::is_same) does, and is false when that fails. So a database, an
/// entry or a value can be unequal to its equal when memory cannot be locked. Code that decides
/// something with the answer should call `is_same`.
impl<T: Zeroize + PartialEq> PartialEq for Value<T> {
    fn eq(&self, other: &Self) -> bool {
        self.is_same(other).unwrap_or_else(|error| {
            FAILED.set(Some(error));
            false
        })
    }
}

thread_local! {
    static FAILED: Cell<Option<ValueError>> = const { Cell::new(None) };
}

/// Notes when `==` could not compare two protected values, for code that is full of `==`.
#[cfg(feature = "_merge")]
pub(crate) struct Comparison(());

#[cfg(feature = "_merge")]
impl Comparison {
    pub(crate) fn start() -> Self {
        FAILED.set(None);
        Comparison(())
    }

    /// Fails if a comparison on this thread has failed since the start.
    pub(crate) fn finish(self) -> Result<(), ValueError> {
        FAILED.take().map_or(Ok(()), Err)
    }
}

impl<T: Zeroize + Eq> Eq for Value<T> {}

#[cfg(feature = "serialization")]
impl<T> serde::Serialize for Value<T>
where
    T: Zeroize + Deref,
    T::Target: Secret + serde::Serialize,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let contents = self.reveal().map_err(serde::ser::Error::custom)?;
        contents.serialize(serializer)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::Value;

    #[test]
    fn test_value() {
        let unprotected: Value<String> = Value::unprotected("test");
        let protected: Value<String> = Value::seal("test").unwrap();
        assert!(!unprotected.is_protected());
        assert!(protected.is_protected());
        assert!(!unprotected.is_empty());
        assert!(!protected.is_empty());

        assert_eq!(&*unprotected.reveal().unwrap(), "test");
        assert_eq!(&*protected.reveal().unwrap(), "test");
        assert_eq!(unprotected.plain().unwrap(), "test");
        assert!(protected.plain().is_none());

        assert_eq!(format!("{}", unprotected), "test");
        assert_eq!(format!("{}", protected), "[redacted]");
        assert_eq!(format!("{:?}", unprotected.reveal().unwrap()), "\"test\"");
        for debug in [
            format!("{:?}", protected),
            format!("{:?}", protected.reveal().unwrap()),
        ] {
            assert!(
                debug.contains("[REDACTED]") && !debug.contains("test"),
                "{}",
                debug
            );
        }

        assert_ne!(unprotected, protected);
        assert_eq!(protected, protected.clone());
        assert_eq!(protected, Value::seal("test").unwrap());
        assert_ne!(protected, Value::seal("Test").unwrap());
    }

    #[test]
    fn a_protected_text_that_is_not_utf_8() {
        let sealed = sealed_values::SealedValue::seal(b"a\xffb").unwrap();
        let value: Value<String> = Value::Protected(sealed);
        assert_eq!(&*value.reveal().unwrap(), "a\u{fffd}b");
        // It keeps the bytes it has.
        assert_eq!(value.len(), 3);
    }
}
