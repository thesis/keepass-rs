use jiff::civil::DateTime;

/// Custom data field for an [Entry][crate::db::Entry] or [Meta][crate::db::Meta] for database-wide
/// custom data
#[derive(Debug, Default, PartialEq, Eq, Clone)]
#[cfg_attr(feature = "serialization", derive(serde::Serialize))]
pub struct CustomDataItem {
    /// Value of the custom data item.
    pub value: Option<CustomDataValue>,

    /// Time the custom data item was last modified
    pub last_modification_time: Option<DateTime>,
}

/// Value of a [CustomDataItem]
///
/// A KDBX file stores every custom data value as text, so a value read from a file is always a
/// [`CustomDataValue::String`].
#[derive(Debug, PartialEq, Eq, Clone)]
#[cfg_attr(feature = "serialization", derive(serde::Serialize))]
pub enum CustomDataValue {
    /// String custom data value
    String(String),

    /// Binary custom data value. It is saved as its base64 text and reads back as that text, in a
    /// [`CustomDataValue::String`].
    Binary(Vec<u8>),
}
