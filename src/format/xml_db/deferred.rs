//! Protected values, kept out of the XML document that serde reads.
//!
//! Downstream fork addition; see `FORK.md`. serde and quick-xml copy the text they read into
//! buffers and strings that nobody wipes. So they get a document with a token in place of each
//! protected value, and the values wait here until the database takes them.

use std::{convert::Infallible, io::BufRead, mem, ops::Range};

use base64::{engine::general_purpose as base64_engine, Engine as _};
use quick_xml::{
    de::{Deserializer, EntityResolver, PredefinedEntityResolver},
    events::{BytesStart, BytesText, Event},
    Reader, XmlVersion,
};
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use super::{
    entry::UnprotectError,
    protected::{is_protected, read_value_text, ValueText, WHITESPACE_BASE64},
    KeePassFile, ParseXmlError,
};
use crate::{
    compression::{Compression, GZipCompression},
    db::{Database, Value},
    sealed::cancel::{Cancel, CancellableSlice, Cancelled, CHUNK},
    variant::InnerCipher,
};
#[cfg(feature = "save_kdbx4")]
use crate::{db::DatabaseSaveError, variant::InnerEncryptor};

/// The elements that tell where a protected value goes, by local name, as serde matches them.
#[derive(Clone, Copy)]
enum Element {
    String,
    Value,
    Binaries,
    Binary,
    Other,
}

impl From<&BytesStart<'_>> for Element {
    fn from(element: &BytesStart<'_>) -> Self {
        match element.local_name().as_ref() {
            "String" => Element::String,
            "Value" => Element::Value,
            "Binaries" => Element::Binaries,
            "Binary" => Element::Binary,
            _ => Element::Other,
        }
    }
}

/// The decrypted protected values of one document.
///
/// Each value has a token, which stands for it in the document. The token holds a random number
/// drawn for this document, so text that was in the file cannot be a token.
pub(crate) struct ProtectedValues {
    token_prefix: String,
    /// The elements around the place in the document that the decryption has reached.
    open_elements: Vec<Element>,
    /// What to write in place of parts of the document, by where each part is, in document order.
    replacements: Vec<(Range<usize>, String)>,
    values: Vec<Option<Zeroizing<Vec<u8>>>>,
    plain: PlainTexts,
}

impl ProtectedValues {
    pub(crate) fn new() -> Result<Self, std::io::Error> {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce)?;
        // Letters, digits and dashes make an entity name. A dash is not Base64, so a token never
        // decodes as a value.
        let token_prefix = format!("protected-{}-", hex::encode(nonce));

        Ok(ProtectedValues {
            plain: PlainTexts {
                token_prefix: token_prefix.clone(),
                texts: Vec::new(),
            },
            token_prefix,
            open_elements: Vec::new(),
            replacements: Vec::new(),
            values: Vec::new(),
        })
    }

    /// Note that the document goes into an element that is not protected.
    pub(crate) fn enter(&mut self, element: &BytesStart<'_>) {
        self.open_elements.push(element.into());
    }

    /// Note that the document comes out of the last element entered.
    pub(crate) fn leave(&mut self) {
        self.open_elements.pop();
    }

    /// Keep the value of a protected element, whose content is at `content` in the document. Call
    /// this in document order.
    ///
    /// An entry's string and an attachment in `Meta/Binaries` get a token to [`take`](Self::take)
    /// the value with. No program is known to protect any other element, and the database has no
    /// protected type for one, so the others read as the Base64 text of the value.
    pub(crate) fn defer(&mut self, element: &BytesStart<'_>, content: Range<usize>, value: Zeroizing<Vec<u8>>) {
        let replacement = if value.is_empty() {
            String::new()
        } else {
            match (self.open_elements.last(), element.into()) {
                (Some(Element::String), Element::Value) | (Some(Element::Binaries), Element::Binary) => {
                    self.values.push(Some(value));
                    format!("{}{}", self.token_prefix, self.values.len() - 1)
                }
                _ => {
                    let text = Zeroizing::new(base64_engine::STANDARD.encode(&*value));
                    self.plain.texts.push(text);
                    format!("&{}{};", self.token_prefix, self.plain.texts.len() - 1)
                }
            }
        };
        self.replacements.push((content, replacement));
    }

    /// Write `text` in place of what is at `at` in the document. The text goes into the document as it
    /// is, so it must not be a protected value. Call this in document order, as with
    /// [`defer`](Self::defer).
    pub(crate) fn replace(&mut self, at: Range<usize>, text: String) {
        self.replacements.push((at, text));
    }

    /// Copy the document, with the tokens in place of the values. `cancel` is consulted before each
    /// [`CHUNK`] of it.
    ///
    /// A token can be longer than the value it replaces, so the copy is sized before it is made: a
    /// buffer that grew would leave parts of the document in freed memory.
    pub(crate) fn document(&self, xml: &[u8], cancel: &Cancel<'_>) -> Result<Zeroizing<Vec<u8>>, Cancelled> {
        let replaced: usize = self.replacements.iter().map(|(at, _)| at.len()).sum();
        let added: usize = self.replacements.iter().map(|(_, text)| text.len()).sum();
        let mut document = Zeroizing::new(Vec::with_capacity(xml.len() - replaced + added));

        let end = (xml.len()..xml.len(), String::new());
        let mut copied = 0;
        let mut next_check = 0;
        for (at, text) in self.replacements.iter().chain([&end]) {
            #[allow(clippy::indexing_slicing)] // the ranges are in order and within the document
            for piece in xml[copied..at.start].chunks(CHUNK).chain([text.as_bytes()]) {
                if document.len() >= next_check {
                    cancel.checkpoint()?;
                    next_check = document.len().saturating_add(CHUNK);
                }
                document.extend_from_slice(piece);
            }
            copied = at.end;
        }
        Ok(document)
    }

    /// Take the value that `token` stands for. `None` when `token` is any other text.
    pub(crate) fn take(&mut self, token: &str) -> Option<Zeroizing<Vec<u8>>> {
        let index: usize = token.strip_prefix(&self.token_prefix)?.parse().ok()?;
        self.values.get_mut(index)?.take()
    }

    /// The value of an entry's string, whose text in the document is `text`.
    pub(super) fn field(
        &mut self,
        text: String,
        is_protected: bool,
        whitespace_base64: bool,
    ) -> Result<Value<String>, UnprotectError> {
        if is_protected {
            let bytes = match self.take(&text) {
                Some(value) => value,
                None => base64_engine::STANDARD.decode(text)?.into(),
            };
            return Ok(Value::protected(into_string_lossy(bytes)));
        }
        if whitespace_base64 {
            let bytes = base64_engine::STANDARD.decode(text)?;
            return Ok(Value::unprotected(String::from_utf8_lossy(&bytes)));
        }
        Ok(Value::unprotected(text))
    }

    /// The attachment in `Meta/Binaries` whose text in the document is `text`.
    pub(super) fn attachment(
        &mut self,
        text: String,
        is_protected: bool,
        is_compressed: bool,
    ) -> Result<Value<Vec<u8>>, UnprotectError> {
        let mut data = match self.take(&text) {
            Some(value) => value,
            None => base64_engine::STANDARD.decode(text)?.into(),
        };
        // A self-closing element carries no gzip stream even when marked Compressed.
        if is_compressed && !data.is_empty() {
            data = GZipCompression.decompress(&data)?.into();
        }
        let data = mem::take(&mut *data);
        Ok(if is_protected {
            Value::protected(data)
        } else {
            Value::unprotected(data)
        })
    }

    /// Deserialize the document that has this list's tokens in it.
    pub(crate) fn deserialize<T: DeserializeOwned>(
        &mut self,
        document: impl BufRead,
    ) -> Result<T, quick_xml::DeError> {
        let plain = mem::take(&mut self.plain);
        T::deserialize(&mut Deserializer::with_resolver(document, plain))
    }
}

/// The Base64 texts of the values that no protected type takes. The document has an XML entity for
/// each.
#[derive(Default)]
struct PlainTexts {
    token_prefix: String,
    texts: Vec<Zeroizing<String>>,
}

impl EntityResolver for PlainTexts {
    type Error = Infallible;

    fn capture(&mut self, _doctype: BytesText<'_>) -> Result<(), Self::Error> {
        Ok(())
    }

    fn resolve(&self, entity: &str) -> Option<&str> {
        match entity.strip_prefix(&self.token_prefix) {
            Some(index) => self.texts.get(index.parse::<usize>().ok()?).map(|t| t.as_str()),
            None => PredefinedEntityResolver.resolve(entity),
        }
    }
}

/// Convert a value to text as `String::from_utf8_lossy` does, without leaving a copy behind.
pub(crate) fn into_string_lossy(mut value: Zeroizing<Vec<u8>>) -> String {
    match String::from_utf8(mem::take(&mut *value)) {
        Ok(text) => text,
        Err(e) => {
            let value = Zeroizing::new(e.into_bytes());
            // The replacement character takes three bytes and stands for at least one, so the
            // text never outgrows this.
            let mut text = String::with_capacity(value.len().saturating_mul(3));
            for chunk in value.utf8_chunks() {
                text.push_str(chunk.valid());
                if !chunk.invalid().is_empty() {
                    text.push(char::REPLACEMENT_CHARACTER);
                }
            }
            text
        }
    }
}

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
    inner_decryptor: &mut dyn InnerCipher,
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

/// Parse an XML document. `header_attachments` are copied.
pub(crate) fn parse_xml(
    data: &[u8],
    header_attachments: &[Value<Vec<u8>>],
    inner_decryptor: &mut dyn InnerCipher,
) -> Result<Database, ParseXmlError> {
    parse_xml_cancellable(
        data,
        header_attachments.to_vec(),
        inner_decryptor,
        &Cancel::never(),
    )
}

/// [`parse_xml`], consulting `cancel` before each [`CHUNK`] of the document that the search for
/// protected values passes over, and with the parser reading the result through a reader that consults
/// it as often and fails once it says stop. The caller tells a cancel from a fault by asking `cancel`.
/// It takes the attachments by value, so they move into the database without a copy.
pub(crate) fn parse_xml_cancellable(
    data: &[u8],
    header_attachments: Vec<Value<Vec<u8>>>,
    inner_decryptor: &mut dyn InnerCipher,
    cancel: &Cancel<'_>,
) -> Result<Database, ParseXmlError> {
    let (data, mut protected) = unprotect_xml(data, inner_decryptor, cancel)?;
    let reader = CancellableSlice::new(&data, cancel);
    let kdbx: KeePassFile = protected.deserialize(reader)?;
    kdbx.xml_to_db(header_attachments, &mut protected)
}

/// The XML of a database. It refers to each attachment by its place in the order of their IDs.
#[cfg(feature = "save_kdbx4")]
pub(crate) fn to_xml(
    db: &Database,
    inner_encryptor: &mut dyn InnerEncryptor,
) -> Result<Zeroizing<Vec<u8>>, DatabaseSaveError> {
    let renumbered;
    let db = if db.has_dense_attachment_ids() {
        db
    } else {
        renumbered = db.with_dense_attachment_ids();
        &renumbered
    };
    let kdbx = KeePassFile::db_to_xml(db, inner_encryptor)?;
    let xml = quick_xml::se::to_string_with_root("KeePassFile", &kdbx)?;
    Ok(Zeroizing::new(xml.into_bytes()))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{
        config::InnerCipherConfig,
        db::{CustomDataValue, Entry},
    };

    const CIPHERS: [InnerCipherConfig; 3] = [
        InnerCipherConfig::Plain,
        InnerCipherConfig::Salsa20,
        InnerCipherConfig::ChaCha20,
    ];

    fn cipher(config: &InnerCipherConfig) -> Box<dyn InnerCipher> {
        config.get_cipher(b"key").unwrap()
    }

    /// Replace each `{{value}}` with its encrypted, Base64 form, in document order.
    fn encrypt(template: &str, config: &InnerCipherConfig) -> String {
        let mut cipher = cipher(config);
        let mut parts = template.split("{{");
        let mut xml = parts.next().unwrap().to_string();
        for part in parts {
            let (value, rest) = part.split_once("}}").unwrap();
            // decrypting and encrypting are the same for a stream cipher
            let value = cipher.decrypt(value.as_bytes()).unwrap();
            xml.push_str(&base64_engine::STANDARD.encode(value));
            xml.push_str(rest);
        }
        xml
    }

    fn document(meta: &str, entry: &str) -> String {
        format!(
            "<KeePassFile><Meta>{meta}</Meta><Root><Group><UUID>tP/vJ/3uSHyomfPZ4dXVlg==</UUID>\
             <Name>Root</Name><Entry><UUID>AAECAwQFBgcICQoLDA0ODw==</UUID>{entry}</Entry></Group></Root>\
             </KeePassFile>"
        )
    }

    fn parse(xml: &str, config: &InnerCipherConfig) -> Result<Database, ParseXmlError> {
        parse_xml(xml.as_bytes(), &[], &mut *cipher(config))
    }

    fn only_entry(db: &Database) -> &Entry {
        db.entries.values().next().unwrap()
    }

    const VERSION: &str = "<UUID>AAECAwQFBgcICQoLDA0ODw==</UUID>";

    #[test]
    fn values_keep_their_place_across_nested_history() {
        let xml = document(
            "",
            &format!(
                r#"<String><Key>A</Key><Value Protected="True">{{{{first}}}}</Value></String>
                <History>
                    <Entry>{VERSION}
                        <String><Key>A</Key><Value Protected="True">{{{{old one}}}}</Value></String>
                        <History><Entry>{VERSION}
                            <String><Key>A</Key><Value Protected="True">{{{{dropped}}}}</Value></String>
                        </Entry></History>
                        <String><Key>B</Key><Value Protected="1">{{{{old one, b}}}}</Value></String>
                    </Entry>
                    <Entry>{VERSION}
                        <String><Key>A</Key><Value Protected="true"> {{{{old two}}}} </Value></String>
                    </Entry>
                </History>
                <String><Key>Empty</Key><Value Protected="True"></Value></String>
                <String><Key>Blank</Key><Value Protected="True"> </Value></String>
                <String><Key>B</Key><Value Protected="True">{{{{a value longer than one block of the key stream, which is sixty-four bytes}}}}</Value></String>
                <String><Key>Open</Key><Value>not protected</Value></String>
                <String><Key>C</Key><Value Protected="True">{{{{last}}}}</Value></String>"#
            ),
        );
        for config in &CIPHERS {
            let db = parse(&encrypt(&xml, config), config).unwrap();
            let entry = only_entry(&db);
            assert_eq!(entry.get("A"), Some("first"));
            assert_eq!(
                entry.get("B"),
                Some("a value longer than one block of the key stream, which is sixty-four bytes")
            );
            assert_eq!(entry.get("C"), Some("last"));
            assert_eq!(entry.get("Open"), Some("not protected"));
            assert!(!entry.fields["Open"].is_protected());
            for key in ["A", "B", "C", "Empty", "Blank"] {
                assert!(entry.fields[key].is_protected(), "{}", key);
            }
            assert_eq!(entry.get("Empty"), Some(""));
            assert_eq!(entry.get("Blank"), Some(""));

            let old = &entry.history.as_ref().unwrap().entries;
            assert_eq!(old.len(), 2);
            assert_eq!(old[0].get("A"), Some("old one"));
            assert_eq!(old[0].get("B"), Some("old one, b"));
            assert_eq!(old[1].get("A"), Some("old two"));
        }
    }

    /// Meta, custom data and the other elements that no program is known to protect.
    #[test]
    fn protected_values_outside_entry_strings() {
        let xml = document(
            r#"<Generator Protected="True">{{generator}}</Generator>
            <Binaries>
                <Binary ID="0" Protected="True">{{attachment}}</Binary>
                <Binary ID="1" Protected="True"/>
            </Binaries>
            <CustomData><Item><Key>k</Key><Value Protected="True">{{custom}}</Value></Item></CustomData>
            <Unknown Protected="True">{{unknown}}</Unknown>"#,
            r#"<OverrideURL Protected="True">{{url}}</OverrideURL>
            <String><Key Protected="True">{{key}}</Key><Value Protected="True">{{value}}</Value></String>"#,
        );
        let base64 = |text: &str| base64_engine::STANDARD.encode(text);
        for config in &CIPHERS {
            let db = parse(&encrypt(&xml, config), config).unwrap();
            assert_eq!(db.meta.generator, Some(base64("generator")));
            assert_eq!(
                db.meta.custom_data["k"].value,
                Some(CustomDataValue::String(base64("custom")))
            );
            let attachment = |id| &db.attachments[&crate::db::AttachmentId::new(id)].data;
            assert!(attachment(0).is_protected());
            assert_eq!(attachment(0).get(), b"attachment");
            assert!(attachment(1).is_protected());
            assert!(attachment(1).get().is_empty());

            let entry = only_entry(&db);
            assert_eq!(entry.override_url, Some(base64("url")));
            assert_eq!(entry.get(&base64("key")), Some("value"));
        }
    }

    #[test]
    fn the_document_holds_no_decrypted_value() {
        let texts = ["generator", "attachment", "custom", "password", "old password"];
        let xml = document(
            r#"<Generator Protected="True">{{generator}}</Generator>
            <Binaries><Binary ID="0" Protected="True">{{attachment}}</Binary></Binaries>
            <CustomData><Item><Key>k</Key><Value Protected="True">{{custom}}</Value></Item></CustomData>"#,
            &format!(
                r#"<String><Key>Password</Key><Value Protected="True">{{{{password}}}}</Value></String>
                <String><Key>Title</Key><Value>a title</Value></String>
                <History><Entry>{VERSION}<String>
                    <Key>Password</Key><Value Protected="True">{{{{old password}}}}</Value>
                </String></Entry></History>"#
            ),
        );
        let config = InnerCipherConfig::ChaCha20;
        let xml = encrypt(&xml, &config);
        let (document, values) =
            unprotect_xml(xml.as_bytes(), &mut *cipher(&config), &Cancel::never()).unwrap();
        let document = std::str::from_utf8(&document).unwrap();

        // The pass found and decrypted them all: three for the database's protected types.
        assert_eq!((values.values.len(), values.plain.texts.len()), (3, 2));
        assert!(document.contains("a title"));
        // "Generator" and "Password" are element and field names too, in another case.
        for text in texts {
            assert!(!document.contains(&format!(">{}<", text)), "{}", text);
            assert!(
                !document.contains(&base64_engine::STANDARD.encode(text)),
                "{}",
                text
            );
        }
    }

    /// Text shaped like a token, in every kind of place, is only text.
    #[test]
    fn a_file_cannot_name_a_protected_value() {
        let config = InnerCipherConfig::ChaCha20;
        let nonce = "0".repeat(32);

        // In a protected element the text is a value to decrypt, and this is not Base64.
        for marker in [
            "0".to_string(),
            "protected-0".into(),
            format!("protected-{nonce}-0"),
        ] {
            let xml = document(
                "",
                &format!(
                    r#"<String><Key>A</Key><Value Protected="True">{{{{secret}}}}</Value></String>
                    <String><Key>B</Key><Value Protected="True">{marker}</Value></String>"#
                ),
            );
            let error = parse(&encrypt(&xml, &config), &config).unwrap_err();
            assert!(
                matches!(error, ParseXmlError::Unprotect(UnprotectError::Base64(_))),
                "{:?}",
                error
            );

            // In an ordinary element it is the element's text.
            let xml = document(
                &format!("<Generator>{marker}</Generator>"),
                &format!(
                    r#"<String><Key>A</Key><Value Protected="True">{{{{secret}}}}</Value></String>
                    <String><Key>B</Key><Value>{marker}</Value></String>"#
                ),
            );
            let db = parse(&encrypt(&xml, &config), &config).unwrap();
            assert_eq!(db.meta.generator.as_deref(), Some(marker.as_str()));
            assert_eq!(only_entry(&db).get("A"), Some("secret"));
            assert_eq!(only_entry(&db).get("B"), Some(marker.as_str()));

            // serde reads these attributes as `Protected="True"` and the pass does not, so the
            // marker reaches the point where a value is taken. Nothing else takes the secret, so it
            // would still be there.
            for attribute in [r#"Protected="&#84;rue""#, r#"x:Protected="True""#] {
                let xml = document(
                    "",
                    &format!(
                        r#"<Unknown><String><Value Protected="True">{{{{secret}}}}</Value></String></Unknown>
                        <String><Key>B</Key><Value {attribute}>{marker}</Value></String>"#
                    ),
                );
                let error = parse(&encrypt(&xml, &config), &config).unwrap_err();
                assert!(
                    matches!(error, ParseXmlError::Unprotect(UnprotectError::Base64(_))),
                    "{}: {:?}",
                    attribute,
                    error
                );
            }
        }

        // An entity is an unknown one, unless it has this document's random number.
        let xml = document(
            &format!(
                r#"<Color Protected="True"/><Generator Protected="True">{{{{secret}}}}</Generator>
                <DatabaseName>&protected-{nonce}-0;</DatabaseName>"#
            ),
            "",
        );
        let error = parse(&encrypt(&xml, &config), &config).unwrap_err();
        assert!(matches!(error, ParseXmlError::Xml(_)), "{:?}", error);
    }

    #[test]
    fn tokens_differ_between_documents_and_work_once() {
        let mut first = ProtectedValues::new().unwrap();
        let mut second = ProtectedValues::new().unwrap();
        first.enter(&BytesStart::new("String"));
        second.enter(&BytesStart::new("String"));
        first.defer(&BytesStart::new("Value"), 0..0, b"one".to_vec().into());
        second.defer(&BytesStart::new("Value"), 0..0, b"two".to_vec().into());
        let token = first.replacements[0].1.clone();
        let other = second.replacements[0].1.clone();

        assert_ne!(token, other);
        assert!(first.take(&other).is_none());
        assert!(first.take(&format!("{}9", token)).is_none());
        assert_eq!(first.take(&token).unwrap().as_slice(), b"one");
        assert!(first.take(&token).is_none());
    }

    #[test]
    fn malformed_protected_values() {
        let config = InnerCipherConfig::ChaCha20;
        let string = |value: &str| {
            document(
                "",
                &format!(r#"<String><Key>A</Key><Value Protected="True">{value}</Value></String>"#),
            )
        };

        for value in ["not base64!", "QQ=", "<Nested/>", "<!-- c -->QQ==", "QU&#74;D"] {
            let error = parse(&string(value), &config).unwrap_err();
            assert!(
                matches!(error, ParseXmlError::Unprotect(UnprotectError::Base64(_))),
                "{}: {:?}",
                value,
                error
            );
        }
        // Also where the value is not used.
        let xml = document(r#"<Unknown Protected="True">not base64!</Unknown>"#, "");
        assert!(matches!(
            parse(&xml, &config),
            Err(ParseXmlError::Unprotect(UnprotectError::Base64(_)))
        ));

        // Bytes that are not UTF-8 become replacement characters.
        for bytes in [
            &b"a\xffb"[..],
            b"\xff\xfe\xfd",
            b"ok \xe2\x82",
            b"\xf0\x9f\x98\x80\xc3",
        ] {
            let value = base64_engine::STANDARD.encode(cipher(&config).decrypt(bytes).unwrap());
            let db = parse(&string(&value), &config).unwrap();
            assert_eq!(
                only_entry(&db).get("A"),
                Some(&*String::from_utf8_lossy(bytes)),
                "{:?}",
                bytes
            );
        }
    }

    /// The tokens here are longer than the values, and the other way round.
    #[test]
    fn the_document_fits_its_buffer() {
        let config = InnerCipherConfig::ChaCha20;
        for value in ["pin".to_string(), "long ".repeat(100)] {
            let xml = document(
                "",
                &format!(
                    r#"<String><Key>A</Key><Value Protected="True">{{{{{value}}}}}</Value></String>
                    <String><Key>B</Key><Value Protected="True">{{{{{value}}}}}</Value></String>"#
                ),
            );
            let xml = encrypt(&xml, &config);
            let (document, _) = unprotect_xml(xml.as_bytes(), &mut *cipher(&config), &Cancel::never()).unwrap();
            assert_ne!(document.len(), xml.len());
            assert_eq!(document.capacity(), document.len());
        }
    }

    /// Both rewrites of the document, in one entry: a token for a protected value, and base64 for
    /// one that is only whitespace.
    #[test]
    fn whitespace_and_protected_values_share_a_document() {
        let xml = document(
            "",
            r#"<String><Key>A</Key><Value Protected="True">{{first}}</Value></String>
            <String><Key>Blank</Key><Value> &#10;</Value></String>
            <String><Key>B</Key><Value Protected="True">{{second}}</Value></String>
            <String><Key>Empty</Key><Value></Value></String>
            <String><Key>Tab</Key><Value Protected="False">&#9;</Value></String>
            <String><Key>Open</Key><Value> text</Value></String>
            <String><Key>C</Key><Value Protected="True">{{ }}</Value></String>"#,
        );
        for config in &CIPHERS {
            let xml = encrypt(&xml, config);
            let (document, values) =
                unprotect_xml(xml.as_bytes(), &mut *cipher(config), &Cancel::never()).unwrap();
            assert_eq!(document.capacity(), document.len());
            assert_eq!(values.values.len(), 3);
            assert!(values.open_elements.is_empty());

            let db = parse(&xml, config).unwrap();
            let entry = only_entry(&db);
            for (key, value) in [
                ("A", "first"),
                ("Blank", " \n"),
                ("B", "second"),
                ("Empty", ""),
                ("Tab", "\t"),
                ("Open", " text"),
                ("C", " "),
            ] {
                assert_eq!(entry.get(key), Some(value), "{}", key);
                assert_eq!(
                    entry.fields[key].is_protected(),
                    ["A", "B", "C"].contains(&key),
                    "{}",
                    key
                );
            }
        }
    }

    #[test]
    fn lossy_text_does_not_reallocate() {
        let text = into_string_lossy(vec![0xff; 100].into());
        assert_eq!(text, "\u{fffd}".repeat(100));
        assert_eq!(text.capacity(), 300);
    }
}
