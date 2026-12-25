//! Decryption of the protected values in the inner XML database of a KDBX file.

use base64::{engine::general_purpose as base64_engine, Engine as _};
use quick_xml::{events::Event, Reader};
use zeroize::Zeroizing;

use crate::{
    cancel::{Cancel, CHUNK},
    crypt::ciphers::Cipher,
    format::xml_db::{deferred::ProtectedValues, entry::UnprotectError, ParseXmlError},
};

/// Decrypt the content of every element marked `Protected="True"`. Returns a copy of the document
/// with a token in place of each value, and the values the tokens stand for.
///
/// All protected values are encrypted with one key stream, in the order they have in the document.
/// Deserializing loses that order: an entry's fields are collected into one list, whether they come
/// before or after its history. So this has to happen first.
///
/// `cancel` is consulted each time the pass has moved [`CHUNK`] further into the document.
pub(crate) fn unprotect_xml(
    xml: &[u8],
    inner_decryptor: &mut dyn Cipher,
    cancel: &Cancel<'_>,
) -> Result<(Vec<u8>, ProtectedValues), ParseXmlError> {
    // The reader skips a byte order mark without counting it in its positions.
    let xml = xml.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(xml);

    let mut values = ProtectedValues::new().map_err(UnprotectError::from)?;
    let mut document = Vec::with_capacity(xml.len());
    let mut copied = 0;

    let mut reader = Reader::from_reader(xml);
    let mut next_check = 0u64;
    loop {
        if reader.buffer_position() >= next_check {
            cancel.checkpoint().map_err(|_| ParseXmlError::Cancelled)?;
            next_check = reader.buffer_position().saturating_add(CHUNK as u64);
        }
        match reader.read_event().map_err(quick_xml::DeError::from)? {
            Event::Start(element) if is_protected(&element)? => {
                let content = reader
                    .read_to_end(element.name())
                    .map_err(quick_xml::DeError::from)?;
                let (start, end) = (content.start as usize, content.end as usize);

                #[allow(clippy::indexing_slicing)] // the reader's positions are within the document
                let (before, value) = (&xml[copied..start], &xml[start..end]);

                let value = base64_engine::STANDARD
                    .decode(value.trim_ascii())
                    .map_err(UnprotectError::from)?;
                let value = Zeroizing::new(inner_decryptor.decrypt(&value).map_err(UnprotectError::from)?);

                document.extend_from_slice(before);
                document.extend_from_slice(values.defer(&element, value).as_bytes());
                copied = end;
            }
            Event::Start(element) => values.enter(&element),
            Event::End(_) => values.leave(),
            Event::Eof => break,
            _ => {}
        }
    }

    #[allow(clippy::indexing_slicing)] // the reader's positions are within the document
    document.extend_from_slice(&xml[copied..]);

    Ok((document, values))
}

/// Whether an element has the attribute `Protected="True"`, read as `cs_bool` does.
fn is_protected(element: &quick_xml::events::BytesStart<'_>) -> Result<bool, ParseXmlError> {
    let attribute = element
        .try_get_attribute("Protected")
        .map_err(|e| quick_xml::DeError::from(quick_xml::Error::from(e)))?;

    Ok(attribute.is_some_and(|a| a.value.eq_ignore_ascii_case("true") || &*a.value == "1"))
}
