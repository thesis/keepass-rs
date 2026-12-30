//! Decryption of the protected values in the inner XML database of a KDBX file, and the encoding of
//! values made only of whitespace, which the deserializer would drop.

use base64::{engine::general_purpose as base64_engine, Engine as _};
use quick_xml::{
    events::{BytesStart, Event},
    Reader, XmlVersion,
};
use zeroize::Zeroizing;

use crate::{
    cancel::{Cancel, CHUNK},
    crypt::ciphers::Cipher,
    format::xml_db::{deferred::ProtectedValues, entry::UnprotectError, ParseXmlError},
};

/// The attribute [`unprotect_xml`] puts on a `<String>`'s `<Value>` whose text it has replaced by
/// that text in base64.
pub(crate) const WHITESPACE_BASE64: &str = "WhitespaceBase64";

/// Decrypt the content of every element marked `Protected="True"`. Returns a copy of the document
/// with a token in place of each value, and the values the tokens stand for. In the copy, the text
/// of every other `<String>`'s `<Value>` that is only whitespace is in base64, marked with
/// [`WHITESPACE_BASE64`].
///
/// All protected values are encrypted with one key stream, in the order they have in the document.
/// Deserializing loses that order: an entry's fields are collected into one list, whether they come
/// before or after its history. So this has to happen first.
///
/// quick-xml's deserializer skips text that is only whitespace before it looks for an element's
/// content, so `<Value Protected="False"> </Value>` and `<Value> </Value>` read as empty. It does
/// so whatever `xml:space` says. The same text in base64 is not blank.
///
/// `cancel` is consulted each time the pass has moved [`CHUNK`] further into the document.
pub(crate) fn unprotect_xml(
    xml: &[u8],
    inner_decryptor: &mut dyn Cipher,
    cancel: &Cancel<'_>,
) -> Result<(Zeroizing<Vec<u8>>, ProtectedValues), ParseXmlError> {
    // The reader skips a byte order mark without counting it in its positions.
    let xml = xml.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(xml);

    let mut values = ProtectedValues::new().map_err(UnprotectError::from)?;

    let mut reader = Reader::from_reader(xml);
    let mut version = XmlVersion::Implicit1_0;
    let mut in_string = false;
    // An event the scan of a `<Value>`'s text read past, for this loop to handle.
    let mut pending = None;
    let mut next_check = 0u64;
    loop {
        if reader.buffer_position() >= next_check {
            cancel.checkpoint().map_err(|_| ParseXmlError::Cancelled)?;
            next_check = reader.buffer_position().saturating_add(CHUNK as u64);
        }
        let event = match pending.take() {
            Some(event) => event,
            None => reader.read_event().map_err(quick_xml::DeError::from)?,
        };
        match event {
            Event::Start(element) if is_protected(&element)? => {
                let content = reader
                    .read_to_end(element.name())
                    .map_err(quick_xml::DeError::from)?;
                let (start, end) = (content.start as usize, content.end as usize);

                #[allow(clippy::indexing_slicing)] // the reader's positions are within the document
                let value = &xml[start..end];

                let value = base64_engine::STANDARD
                    .decode(value.trim_ascii())
                    .map_err(UnprotectError::from)?;
                let value = Zeroizing::new(inner_decryptor.decrypt(&value).map_err(UnprotectError::from)?);

                values.defer(&element, start..end, value);
            }
            Event::Start(element) if in_string && element.name().as_ref() == "Value" => {
                if element
                    .try_get_attribute(WHITESPACE_BASE64)
                    .map_err(|e| quick_xml::DeError::from(quick_xml::Error::from(e)))?
                    .is_some()
                {
                    return Err(quick_xml::DeError::Custom(format!(
                        "reserved attribute {WHITESPACE_BASE64} on <Value>"
                    ))
                    .into());
                }

                let tag_end = reader.buffer_position() as usize;
                match read_value_text(&mut reader, version)? {
                    ValueText::Blank { text, end } => {
                        // The start tag ends in `>`: put the attribute before it.
                        let replacement = format!(
                            " {WHITESPACE_BASE64}=\"True\">{}",
                            base64_engine::STANDARD.encode(text)
                        );
                        values.replace(tag_end.saturating_sub(1)..end, replacement);
                    }
                    ValueText::Other { next } => {
                        values.enter(&element);
                        pending = next;
                    }
                }
            }
            Event::Start(element) => {
                in_string |= element.name().as_ref() == "String";
                values.enter(&element);
            }
            Event::End(element) => {
                in_string &= element.name().as_ref() != "String";
                values.leave();
            }
            Event::Decl(decl) => {
                version = decl.xml_version().map_err(quick_xml::DeError::from)?;
            }
            Event::Eof => break,
            _ => {}
        }
    }

    let document = values
        .document(xml, cancel)
        .map_err(|_| ParseXmlError::Cancelled)?;

    Ok((document, values))
}

/// What [`read_value_text`] found in an element.
enum ValueText<'a> {
    /// Text that is not empty and is only whitespace, and the position of the end tag after it.
    Blank { text: String, end: usize },

    /// Anything else, and the event the scan stopped at when the caller has to handle it.
    Other { next: Option<Event<'a>> },
}

/// Reads the text of an element up to its end tag, as quick-xml's deserializer puts it together:
/// character references resolved, CDATA included and comments skipped. The scan stops at the first
/// character that is not whitespace.
fn read_value_text<'a>(
    reader: &mut Reader<&'a [u8]>,
    version: XmlVersion,
) -> Result<ValueText<'a>, ParseXmlError> {
    // The characters quick-xml's deserializer counts as whitespace, which are XML's.
    let is_blank = |text: &str| text.chars().all(|c| matches!(c, ' ' | '\t' | '\n' | '\r'));

    let mut text = String::new();
    loop {
        let position = reader.buffer_position() as usize;
        let event = reader.read_event().map_err(quick_xml::DeError::from)?;
        let piece = match &event {
            Event::Text(t) => t.xml_content(version),
            Event::CData(c) => c.xml_content(version),
            Event::GeneralRef(r) => match r.resolve_char_ref().map_err(quick_xml::DeError::from)? {
                Some(c) => c.to_string().into(),
                // An entity such as `&amp;` stands for a character that is not whitespace.
                None => return Ok(ValueText::Other { next: None }),
            },
            Event::Comment(_) | Event::PI(_) => continue,
            Event::End(_) if !text.is_empty() => return Ok(ValueText::Blank { text, end: position }),
            _ => return Ok(ValueText::Other { next: Some(event) }),
        };
        if !is_blank(&piece) {
            return Ok(ValueText::Other { next: None });
        }
        text.push_str(&piece);
    }
}

/// Whether an element has the attribute `Protected="True"`, read as `cs_bool` does.
fn is_protected(element: &BytesStart<'_>) -> Result<bool, ParseXmlError> {
    let attribute = element
        .try_get_attribute("Protected")
        .map_err(|e| quick_xml::DeError::from(quick_xml::Error::from(e)))?;

    Ok(attribute.is_some_and(|a| a.value.eq_ignore_ascii_case("true") || &*a.value == "1"))
}
