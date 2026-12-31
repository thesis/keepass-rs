//! Compares `sealed-values` with upstream's code for KDBX4 files, on input
//! that a fuzzer makes.
//!
//! ```text
//!   input --> a file --+--> the old reader --+--> same result?
//!                      +--> the new reader --+
//! ```
//!
//! Each function is one fuzz target. The tests below run them on made-up
//! input, so they need no fuzzer.

use std::io::{Read, Write};
use std::sync::{Arc, OnceLock};

use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeEncrypt, KeyIvInit};
use chacha20::cipher::StreamCipher;
use hmac::{Hmac, KeyInit, Mac};
use keepass_upstream::config::{CompressionConfig, DatabaseConfig, KdfConfig, OuterCipherConfig};
use keepass_upstream::db::{fields, Value};
use keepass_upstream::{Database, DatabaseKey};
use sealed_values::{Attachment, Cipher, Encoding, Error, FileKeys, NewAttachment, OuterCipher};
use sealed_values::{Payload, PayloadWriter, SealedValue};
use sha2::{Digest, Sha256, Sha512};
use shrouded::Expose;

/// The start of a file that the old code wrote, and its transformed key. All
/// else is made anew.
struct Template {
    cipher: OuterCipher,
    gzip: bool,
    /// What is in front of the hash of the header.
    header: Vec<u8>,
    transformed: [u8; 32],
}

fn database_key() -> DatabaseKey {
    DatabaseKey::new().with_password("fuzz")
}

/// One file of each kind. The key derivation is the cheapest there is.
fn template(which: u8) -> &'static Template {
    static ALL: OnceLock<Vec<Template>> = OnceLock::new();
    let all = ALL.get_or_init(|| {
        let ciphers = [
            (OuterCipher::Aes256, OuterCipherConfig::AES256),
            (OuterCipher::Twofish, OuterCipherConfig::Twofish),
            (OuterCipher::ChaCha20, OuterCipherConfig::ChaCha20),
        ];
        let mut all = Vec::new();
        for (cipher, outer) in ciphers {
            for gzip in [false, true] {
                let mut config = DatabaseConfig::default();
                config.outer_cipher_config = outer.clone();
                config.compression_config = if gzip {
                    CompressionConfig::GZip
                } else {
                    CompressionConfig::None
                };
                config.kdf_config = KdfConfig::Aes { rounds: 1 };
                let mut file = Vec::new();
                Database::with_config(config)
                    .save(&mut file, database_key())
                    .unwrap();
                let key = keepass::DatabaseKey::new().with_password("fuzz");
                let (_, key) = keepass::Database::open_capturing_key(&mut &file[..], key).unwrap();
                all.push(Template {
                    cipher,
                    gzip,
                    header: file[..header_fields(&file).1].to_vec(),
                    transformed: *key.unwrap().as_bytes(),
                });
            }
        }
        all
    });
    &all[usize::from(which) % all.len()]
}

/// Where the value of each header field is, by kind, and where the header
/// ends.
fn header_fields(file: &[u8]) -> (Vec<(u8, std::ops::Range<usize>)>, usize) {
    let mut fields = Vec::new();
    let mut at = 12;
    loop {
        let kind = file[at];
        let len = u32::from_le_bytes(file[at + 1..at + 5].try_into().unwrap()) as usize;
        at += 5;
        fields.push((kind, at..at + len));
        at += len;
        if kind == 0 {
            return (fields, at);
        }
    }
}

const SEED: u8 = 4;
const IV: u8 = 7;

impl Template {
    fn field(&self, kind: u8) -> &[u8] {
        let (fields, _) = header_fields(&self.header);
        let (_, range) = fields.into_iter().find(|f| f.0 == kind).unwrap();
        &self.header[range]
    }

    fn leaves_padding(&self) -> bool {
        self.cipher == OuterCipher::Twofish && !self.gzip
    }

    fn encoding(&self) -> Encoding<'_> {
        Encoding {
            cipher: self.cipher,
            iv: self.field(IV),
            gzip: self.gzip,
        }
    }

    fn encrypt(&self, plain: &[u8]) -> Vec<u8> {
        let key = Sha256::digest([self.field(SEED), &self.transformed].concat());
        let iv = self.field(IV);
        match self.cipher {
            OuterCipher::Aes256 => cbc::Encryptor::<aes::Aes256>::new_from_slices(&key, iv)
                .unwrap()
                .encrypt_padded_vec::<Pkcs7>(plain),
            OuterCipher::Twofish => cbc::Encryptor::<twofish::Twofish>::new_from_slices(&key, iv)
                .unwrap()
                .encrypt_padded_vec::<Pkcs7>(plain),
            OuterCipher::ChaCha20 => {
                let mut out = plain.to_vec();
                chacha20::ChaCha20::new_from_slices(&key, iv)
                    .unwrap()
                    .apply_keystream(&mut out);
                out
            }
        }
    }

    fn mac(&self, block: u64, parts: &[&[u8]]) -> [u8; 32] {
        let key = Sha512::digest([self.field(SEED), &self.transformed, &[1]].concat());
        let key = Sha512::digest([&block.to_le_bytes()[..], &key].concat());
        let mut mac = Hmac::<Sha256>::new_from_slice(&key).unwrap();
        parts.iter().for_each(|p| mac.update(p));
        mac.finalize().into_bytes().into()
    }

    /// Signed blocks of these lengths, over and over, and the empty one.
    fn blocks(&self, data: &[u8], lengths: &[usize]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut rest = data;
        let mut lengths = lengths.iter().cycle();
        for index in 0u64.. {
            let len = (*lengths.next().unwrap())
                .clamp(1, rest.len().max(1))
                .min(rest.len());
            let (block, after) = rest.split_at(len);
            let size = (len as u32).to_le_bytes();
            out.extend(self.mac(index, &[&index.to_le_bytes(), &size, block]));
            out.extend(size);
            out.extend(block);
            if block.is_empty() {
                break;
            }
            rest = after;
        }
        out
    }

    fn file(&self, blocks: &[u8]) -> Vec<u8> {
        let mut file = self.header.clone();
        file.extend(Sha256::digest(&self.header));
        file.extend(self.mac(u64::MAX, &[&self.header]));
        file.extend(blocks);
        file
    }

    fn keys(&self) -> FileKeys {
        FileKeys::new(self.field(SEED), &self.transformed).unwrap()
    }
}

fn gzip(plain: &[u8], level: u32) -> Vec<u8> {
    let mut to = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(level % 10));
    to.write_all(plain).unwrap();
    to.finish().unwrap()
}

fn old_xml(file: &[u8]) -> Result<Vec<u8>, String> {
    Database::get_xml(&mut &file[..], database_key()).map_err(|e| format!("{e:?}"))
}

/// Whether both readers gave the same XML. The old one leaves the padding of
/// Twofish at the end of a payload that is not compressed: 1 to 16 bytes that
/// each hold their number. The commit in `fork/upstream-base` has that fault,
/// and upstream has fixed it since. After the merge that brings the fix, only
/// `old == new` may stay here, and `reads_into_padding` has to go.
fn same_xml(template: &Template, old: &[u8], new: &[u8]) -> bool {
    old == new
        || template.leaves_padding()
            && old.strip_prefix(new).is_some_and(|rest| {
                (1..=16).contains(&rest.len()) && rest.iter().all(|b| usize::from(*b) == rest.len())
            })
}

fn new_payload(template: &Template, data: &[u8]) -> Result<Payload, Error> {
    let read = template.keys().read_payload(template.encoding(), data, &|| true);
    if let Err(error @ (Error::Memory(_) | Error::Random | Error::Signals | Error::Cancelled)) = &read {
        panic!("not an error of the file: {error}");
    }
    read
}

/// Whether the old reader opened this payload only because of that padding: the
/// inner header is a few bytes too short, and takes them from there. Then the
/// new reader finds the same XML once the padding is part of the payload.
fn reads_into_padding(template: &Template, payload: &[u8], old: &[u8]) -> bool {
    let len = 16 - payload.len() % 16;
    let padded = [payload, &[len as u8; 16][..len]].concat();
    template.leaves_padding()
        && new_payload(template, &template.encrypt(&padded)).is_ok_and(|new| new.xml[..] == *old)
}

/// Reads whatever is in a file's encryption.
///
/// The first byte says what kind of file it is, and what the rest of the
/// input is: the payload, the compressed payload, or its encrypted bytes.
pub fn read_payload(input: &[u8]) {
    let [kind, rest @ ..] = input else { return };
    let template = template(kind & 7);
    let mut payload = None;
    let data = match kind >> 6 {
        0 | 1 => {
            payload = Some(rest.to_vec());
            template.encrypt(&if template.gzip {
                gzip(rest, u32::from(kind >> 3))
            } else {
                rest.to_vec()
            })
        }
        2 => {
            if template.gzip {
                let mut all = Vec::new();
                let read = flate2::read::GzDecoder::new(rest).read_to_end(&mut all);
                payload = read.is_ok().then_some(all);
            } else {
                payload = Some(rest.to_vec());
            }
            template.encrypt(rest)
        }
        _ => rest.to_vec(),
    };
    let old = old_xml(&template.file(&template.blocks(&data, &[usize::MAX])));
    let new = new_payload(template, &data);
    let new = match (old, new) {
        (Err(_), Err(_)) => return,
        (Ok(old), Ok(new)) => {
            assert!(same_xml(template, &old, &new.xml), "not the same XML");
            new
        }
        (Ok(old), Err(Error::InnerHeader))
            if payload
                .as_ref()
                .is_some_and(|payload| reads_into_padding(template, payload, &old)) =>
        {
            return
        }
        (old, new) => panic!(
            "the old reader: {:?}, the new one: {:?}",
            old.map(|_| ()),
            new.map(|_| ())
        ),
    };
    let Some(payload) = payload else { return };
    same_contents(template, &payload[..payload.len() - new.xml.len()], new);
}

/// The old reader gives the attachments and the protected values only with
/// an XML that refers to them. So this puts one behind the same inner header.
fn same_contents(template: &Template, inner_header: &[u8], new: Payload) {
    let refs: String = (0..new.attachments.len())
        .map(|i| format!("<Binary><Key>{i}</Key><Value Ref=\"{i}\"/></Binary>"))
        .collect();
    // 48 bytes, encrypted or not.
    let sealed = "QUFB".repeat(16);
    let xml = format!(
        "<?xml version=\"1.0\"?><KeePassFile><Meta></Meta><Root><Group>\
         <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>n</Name><Entry>\
         <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>\
         <String><Key>Password</Key><Value Protected=\"True\">{sealed}</Value></String>\
         {refs}</Entry></Group></Root></KeePassFile>"
    );
    let payload = [inner_header, xml.as_bytes()].concat();
    let zipped = if template.gzip { gzip(&payload, 1) } else { payload };
    let file = template.file(&template.blocks(&template.encrypt(&zipped), &[usize::MAX]));
    let old = Database::open(&mut &file[..], database_key()).unwrap();
    let entry = old.iter_all_entries().next().unwrap();

    for (i, attachment) in new.attachments.iter().enumerate() {
        let old = entry.attachment_by_name(&i.to_string()).unwrap();
        match attachment {
            Attachment::Plain(bytes) => {
                assert!(!old.is_protected());
                assert!(old.get() == bytes, "attachment {i} differs");
            }
            Attachment::Sealed(value) => {
                assert!(old.is_protected());
                assert!(
                    old.get() == value.reveal().unwrap().expose(),
                    "attachment {i} differs"
                );
            }
        }
    }
    assert_eq!(entry.attachments_named().count(), new.attachments.len());

    let encrypted = [0x41, 0x41, 0x41].repeat(16);
    let new = match new.key {
        None => encrypted,
        Some(key) => SealedValue::from_file(&Arc::new(key), 0, encrypted)
            .reveal()
            .unwrap()
            .expose()
            .to_vec(),
    };
    let old = entry.fields.get(fields::PASSWORD).unwrap().get();
    assert!(
        *old == *String::from_utf8_lossy(&new),
        "the protected value differs"
    );
}

/// Reads a file whose blocks were changed.
///
/// The first byte says what kind of file it is, the next four how long its
/// blocks are, and the one after how many changes there are. Each takes
/// three bytes: two for the place, and one for what to do there.
pub fn read_blocks(input: &[u8]) {
    let [kind, a, b, c, d, changes, rest @ ..] = input else {
        return;
    };
    let template = template(*kind);
    let (changes, text) = rest.split_at(rest.len().min(usize::from(changes % 8) * 3));
    let mut payload = vec![1, 4, 0, 0, 0, 3, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    payload.extend(text);
    let zipped = if template.gzip { gzip(&payload, 6) } else { payload };
    let lengths = [a, b, c, d].map(|len| usize::from(*len));
    let mut blocks = template.blocks(&template.encrypt(&zipped), &lengths);
    for change in changes.as_chunks::<3>().0 {
        let at = usize::from(u16::from_le_bytes([change[0], change[1]])) % (blocks.len() + 1);
        match change[2] {
            0 => blocks.truncate(at),
            1 => blocks.insert(at, change[0]),
            2 => blocks.extend_from_within(at..),
            3 if at < blocks.len() => drop(blocks.remove(at)),
            4 => drop(blocks.drain(..at)),
            bits if at < blocks.len() => blocks[at] ^= bits,
            _ => {}
        }
    }
    let file = template.file(&blocks);
    let old = old_xml(&file);
    let keys = template.keys();
    let after = template.header.len() + 32;
    let mac = file[after..after + 32].try_into().unwrap();
    assert!(keys.check_header(&template.header, mac).unwrap());
    let new = keys
        .read_blocks(&blocks, &|| true)
        .and_then(|data| new_payload(template, &data));
    match (old, new) {
        (Err(_), Err(_)) => {}
        (Ok(old), Ok(new)) => assert!(same_xml(template, &old, &new.xml), "not the same XML"),
        (old, new) => panic!(
            "the old reader: {:?}, the new one: {:?}",
            old.map(|_| ()),
            new.map(|_| ())
        ),
    }
}

/// Writes a file, and reads it with the old reader and the new one.
///
/// The first byte says what kind of file it is, the second which stream
/// cipher it has and how many attachments. Each attachment starts with three
/// bytes: whether it is protected, and its length. What is left is the
/// password of an entry.
pub fn write_read(input: &[u8]) {
    let [kind, how, rest @ ..] = input else { return };
    let template = template(*kind);
    let stream = match how % 3 {
        0 => None,
        1 => Some(Cipher::Salsa20),
        _ => Some(Cipher::ChaCha20),
    };
    let mut rest = rest;
    let mut attachments = Vec::new();
    for _ in 0..how / 3 % 8 {
        let [protected, a, b, after @ ..] = rest else {
            break;
        };
        let len = usize::from(u16::from_le_bytes([*a, *b]));
        // Up to a megabyte or so, from few bytes of input.
        let some = after.len().min(len % 64);
        let (pattern, after) = after.split_at(some);
        let times = (len / 64 * 32).checked_div(some).map_or(0, |n| n + 1);
        attachments.push((protected % 2 == 1, pattern.repeat(times)));
        rest = after;
    }
    let password = String::from_utf8_lossy(rest);

    let mut writer = PayloadWriter::new(&template.transformed, template.cipher, stream).unwrap();
    let value = SealedValue::seal(password.as_bytes()).unwrap();
    let encrypted = match writer.stream() {
        Some(stream) => stream.append(&value).unwrap(),
        None => password.as_bytes().to_vec(),
    };
    let refs: String = (0..attachments.len())
        .map(|i| format!("<Binary><Key>{i}</Key><Value Ref=\"{i}\"/></Binary>"))
        .collect();
    let xml = format!(
        "<?xml version=\"1.0\"?><KeePassFile><Meta></Meta><Root><Group>\
         <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>n</Name><Entry>\
         <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>\
         <String><Key>Password</Key><Value Protected=\"True\">{}</Value></String>\
         {refs}</Entry></Group></Root></KeePassFile>",
        base64(&encrypted)
    );

    let mut header = template.header.clone();
    let (fields, _) = header_fields(&header);
    for (kind, range) in fields {
        match kind {
            SEED => header[range].copy_from_slice(writer.seed()),
            IV => header[range].copy_from_slice(writer.iv()),
            _ => {}
        }
    }
    let mac = writer.header_mac(&header).unwrap();
    let sealed: Vec<_> = attachments
        .iter()
        .map(|(protected, bytes)| protected.then(|| SealedValue::seal(bytes).unwrap()))
        .collect();
    let new: Vec<_> = sealed
        .iter()
        .zip(&attachments)
        .map(|(sealed, (_, bytes))| match sealed {
            Some(value) => NewAttachment::Sealed(value),
            None => NewAttachment::Plain(bytes),
        })
        .collect();
    let blocks = writer.write(template.gzip, &new, xml.as_bytes()).unwrap();

    let mut file = header.clone();
    file.extend(Sha256::digest(&header));
    file.extend(mac);
    file.extend(&blocks);
    assert!(same_xml(template, &old_xml(&file).unwrap(), xml.as_bytes()));
    let old = Database::open(&mut &file[..], database_key()).unwrap();
    let entry = old.iter_all_entries().next().unwrap();
    assert_eq!(entry.attachments_named().count(), attachments.len());
    for (i, (protected, bytes)) in attachments.iter().enumerate() {
        let old = entry.attachment_by_name(&i.to_string()).unwrap();
        assert_eq!(old.is_protected(), *protected);
        assert!(old.get() == bytes, "attachment {i} differs");
    }
    let old = entry.fields.get(fields::PASSWORD).map(Value::get);
    // The old reader leaves out a field with no text.
    assert!(
        old.map_or("", |s| s.as_str()) == password,
        "the protected value differs"
    );

    let new = Template {
        cipher: template.cipher,
        gzip: template.gzip,
        header,
        transformed: template.transformed,
    };
    let data = new.keys().read_blocks(&blocks, &|| true).unwrap();
    assert!(*new_payload(&new, &data).unwrap().xml == xml.as_bytes());
}

fn base64(bytes: &[u8]) -> String {
    const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for three in bytes.chunks(3) {
        let bits = three.iter().fold(0u32, |bits, b| bits << 8 | u32::from(*b)) << (8 * (3 - three.len()));
        for i in 0..4 {
            out.push(if i <= three.len() {
                char::from(LETTERS[(bits >> (18 - 6 * i)) as usize & 63])
            } else {
                '='
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Numbers that are the same each time.
    struct Numbers(u64);

    impl Numbers {
        fn next(&mut self) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 16) as usize
        }

        /// Half zeros and small numbers, as lengths and kinds have.
        fn bytes(&mut self, len: usize) -> Vec<u8> {
            (0..len)
                .map(|_| {
                    let n = self.next();
                    if n.is_multiple_of(2) {
                        (n >> 8) as u8 % 5
                    } else {
                        (n >> 8) as u8
                    }
                })
                .collect()
        }
    }

    /// Fields that are mostly right.
    fn inner_header(numbers: &mut Numbers) -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0..numbers.next() % 8 + 2 {
            let kind = if numbers.next().is_multiple_of(40) {
                numbers.next() as u8
            } else if i < 2 {
                i as u8 + 1
            } else {
                3
            };
            let data = if kind == 1 && !numbers.next().is_multiple_of(20) {
                vec![[0, 2, 3][numbers.next() % 3], 0, 0, 0]
            } else {
                let len = [0, 1, 4, 64, 5000][numbers.next() % 5];
                numbers.bytes(len)
            };
            out.push(kind);
            out.extend((data.len() as u32).to_le_bytes());
            out.extend(data);
        }
        out.extend([0; 5]);
        out
    }

    #[test]
    fn both_readers_agree_on_payloads() {
        let mut numbers = Numbers(1);
        for round in 0..6000 {
            let mut input = vec![numbers.next() as u8];
            let mut payload = inner_header(&mut numbers);
            let more = numbers.next() % 3000;
            payload.extend(numbers.bytes(more));
            if input[0] >> 6 == 2 && template(input[0] & 7).gzip {
                payload = gzip(&payload, round);
            }
            for _ in 0..numbers.next() % 3 {
                let at = numbers.next() % payload.len();
                payload[at] ^= 1 << (numbers.next() % 8);
            }
            if numbers.next().is_multiple_of(8) {
                payload.truncate(numbers.next() % payload.len());
            }
            input.extend(payload);
            read_payload(&input);
        }
        for kind in 0..=255 {
            read_payload(&[kind]);
        }
    }

    /// An input that the fuzzer found. The last field of the inner header is
    /// one byte short, and the old reader takes that byte from the padding.
    #[test]
    fn a_header_that_ends_in_the_padding_is_a_known_difference() {
        let mut payload = [
            &[2, 1, 0, 0, 0, 0][..],
            &[1, 4, 0, 0, 0, 0, 0, 0, 0],
            &[0, 96, 0, 0, 0],
            &[7; 95],
        ]
        .concat();
        let twofish = template(2);
        assert!(twofish.leaves_padding());
        read_payload(&[&[2][..], &payload].concat());
        assert!(matches!(
            new_payload(twofish, &twofish.encrypt(&payload)),
            Err(Error::InnerHeader)
        ));

        payload.push(7);
        read_payload(&[&[2][..], &payload].concat());
        assert!(new_payload(twofish, &twofish.encrypt(&payload)).is_ok());
    }

    /// An input that the fuzzer found. The inner header has two cipher IDs,
    /// the first of them unknown.
    #[test]
    fn both_readers_refuse_an_unknown_cipher_before_a_known_one() {
        let input = [
            &[0x23][..],
            &[2, 2, 0, 0, 0, 0x23, 2],
            &[2, 2, 0, 0, 0, 0x24, 0],
            &[1, 17, 0, 0, 0],
            &[0, 0, 9, 0, 0x10, 1, 0x2c, 0, 0, 0x23, 2, 2, 0, 0, 0, 0, 0x10],
            &[1, 17, 0, 0, 0],
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0x2a, 0x7a, 0, 0x4b, 0, 0xcb, 0, 0],
            &[0; 5],
        ]
        .concat();
        read_payload(&input);
    }

    #[test]
    fn both_readers_agree_on_blocks() {
        let mut numbers = Numbers(2);
        for _ in 0..6000 {
            let len = numbers.next() % 900;
            read_blocks(&numbers.bytes(len));
        }
    }

    #[test]
    fn both_readers_read_what_is_written() {
        let mut numbers = Numbers(3);
        for _ in 0..1500 {
            let len = numbers.next() % 500;
            write_read(&numbers.bytes(len));
        }
    }
}
