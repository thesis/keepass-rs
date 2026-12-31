//! Writes what a KDBX4 file has inside its blocks.
//!
//! ```text
//!   inner key, protected attachments --+
//!                   (locked memory)    |
//!                                      v
//!   XML, other attachments ------> encrypt --> sign --> blocks
//!     (compressed before)        1 kB at once
//! ```
//!
//! The compressor needs more locked memory than a process may have, so it
//! gets only what is not secret. The inner key and the protected attachments
//! go into the compressed data as they are, which gzip has a kind of block
//! for.

use std::io::Write;

use aes::Aes256;
use cbc::cipher::consts::U16;
use cbc::cipher::{Array, BlockModeEncrypt};
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use flate2::write::DeflateEncoder;
use flate2::Compression;
use hmac::Mac;
use shrouded::Expose;
use twofish::Twofish;
use zeroize::Zeroizing;

use crate::backend::run_and_wipe;
use crate::kept::Kept;
use crate::keys::{FileKeys, STEP};
use crate::read::OuterCipher;
use crate::value::copy;
use crate::{Cipher, Error, Failed, SealedValue, StreamWriter};

/// How much is encrypted at once: a whole number of blocks.
const PIECE: usize = 1 << 10;
/// What a block of a cipher has.
const BLOCK: usize = 16;
/// How much of the contents is in one signed block: a megabyte, as in other
/// programs.
const SIGNED: usize = STEP;
/// The most that fits in a part of gzip data that is not compressed.
const STORED: usize = 65535;

/// An attachment for a new file.
#[derive(Clone, Copy)]
pub enum NewAttachment<'a> {
    Plain(&'a [u8]),
    /// One that the file marks as protected. It is not compressed.
    Sealed(&'a SealedValue),
}

/// A new KDBX4 file, from its keys to its last block.
///
/// It makes the seed, the IV and the inner key itself, and writes one file.
/// So no two files have the same keys, and nothing is encrypted twice at one
/// place.
///
/// 1. Encrypt each protected value of the XML with [`stream`](Self::stream),
///    in order.
/// 2. Put [`seed`](Self::seed) and [`iv`](Self::iv) in the header, and
///    [`header_mac`](Self::header_mac) after it.
/// 3. [`write`](Self::write) the rest.
#[derive(Debug)]
pub struct PayloadWriter {
    pub(crate) keys: FileKeys,
    cipher: OuterCipher,
    seed: [u8; 32],
    iv: [u8; 16],
    stream: Option<StreamWriter>,
}

impl PayloadWriter {
    /// Starts a file under `transformed`, the key that the key derivation
    /// function gives. Pass it from locked memory.
    ///
    /// Without a `stream` the protected values are not encrypted a second
    /// time.
    pub fn new(transformed: &[u8; 32], cipher: OuterCipher, stream: Option<Cipher>) -> Result<Self, Error> {
        let (mut seed, mut iv) = ([0; 32], [0; 16]);
        // Neither is a secret.
        getrandom::fill(&mut seed).map_err(|_| Error::Random)?;
        getrandom::fill(&mut iv).map_err(|_| Error::Random)?;
        Ok(Self {
            keys: FileKeys::new(&seed, transformed)?,
            cipher,
            seed,
            iv,
            stream: stream.map(StreamWriter::new).transpose()?,
        })
    }

    /// The seed for the header.
    pub fn seed(&self) -> &[u8] {
        &self.seed
    }

    /// The IV for the header.
    pub fn iv(&self) -> &[u8] {
        self.iv.split_at(self.cipher.iv_len()).0
    }

    /// The MAC to write after the header.
    pub fn header_mac(&self, header: &[u8]) -> Result<[u8; 32], Error> {
        self.keys.sign(u64::MAX, &[header])
    }

    /// What encrypts the protected values of the XML.
    pub fn stream(&mut self) -> Option<&mut StreamWriter> {
        self.stream.as_mut()
    }

    /// Encrypts and signs the contents. Returns the blocks, which are the
    /// rest of the file.
    pub fn write(self, gzip: bool, attachments: &[NewAttachment<'_>], xml: &[u8]) -> Result<Vec<u8>, Error> {
        let mut to = Encrypted {
            file: &self,
            state: Kept::new(State::new())?,
            out: Vec::with_capacity(xml.len()),
        };
        if gzip {
            // What every gzip stream starts with, no flags, no time, and no
            // word on the system.
            to.push(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff])?;
        }

        // The first two fields. The second has the inner key.
        let (id, key): (u32, &[u8]) = match &self.stream {
            None => (0, &[0]),
            Some(stream) => match stream.cipher() {
                Cipher::Salsa20 => (2, stream.inner_key().expose()),
                Cipher::ChaCha20 => (3, stream.inner_key().expose()),
            },
        };
        let mut head = [1, 4, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0];
        copy(head.split_at_mut(5).1, &id.to_le_bytes());
        copy(head.split_at_mut(10).1, &length(key.len())?);
        let split = head.len();
        to.push_secret(gzip, split.saturating_add(key.len()), &|skip, piece| {
            let (first, rest) = piece.split_at_mut(split.saturating_sub(skip).min(piece.len()));
            copy(first, head.split_at_checked(skip).ok_or(Failed::StreamEnd)?.1);
            copy(
                rest,
                key.split_at_checked(skip.saturating_sub(split))
                    .ok_or(Failed::StreamEnd)?
                    .1,
            );
            Ok(())
        })?;

        let mut plain = Vec::new();
        for attachment in attachments {
            let (len, protected) = match attachment {
                NewAttachment::Plain(bytes) => (bytes.len(), 0),
                NewAttachment::Sealed(value) => (value.len(), 1),
            };
            let [a, b, c, d] = length(len.saturating_add(1))?;
            plain.push(Part::Head([3, a, b, c, d, protected]));
            match attachment {
                NewAttachment::Plain(bytes) => plain.push(Part::Bytes(bytes)),
                NewAttachment::Sealed(value) => {
                    to.push_plain(gzip, &plain, false)?;
                    plain.clear();
                    to.push_secret(gzip, value.len(), &|skip, piece| value.open_into(skip, piece))?;
                }
            }
        }
        plain.push(Part::Bytes(&[0; 5]));
        plain.push(Part::Bytes(xml));
        to.push_plain(gzip, &plain, true)?;
        to.finish(gzip)?;

        let contents = to.out;
        let mut out = Vec::with_capacity(contents.len().saturating_add(contents.len() / 1000).max(80));
        // An empty block is the last.
        for (block, index) in contents.chunks(SIGNED).chain([&[][..]]).zip(0u64..) {
            let size = length(block.len())?;
            out.extend(self.keys.sign(index, &[&index.to_le_bytes(), &size, block])?);
            out.extend(size);
            out.extend(block);
        }
        Ok(out)
    }
}

fn whole_blocks(len: usize) -> usize {
    len.saturating_sub(len % BLOCK)
}

fn length(len: usize) -> Result<[u8; 4], Error> {
    let len = u32::try_from(len).map_err(|_| Error::TooLong)?;
    Ok(len.to_le_bytes())
}

impl FileKeys {
    /// The MAC of `parts`, one after the other, under the key of a block.
    fn sign(&self, block: u64, parts: &[&[u8]]) -> Result<[u8; 32], Error> {
        let mut out = [0; 32];
        run_and_wipe(|| {
            let mut mac = self.mac(block)?;
            for part in parts {
                mac.update(part);
            }
            copy(&mut out, &mac.finalize().into_bytes());
            Ok(())
        })?;
        Ok(out)
    }
}

/// A part of the contents that is no secret.
enum Part<'a> {
    Head([u8; 6]),
    Bytes(&'a [u8]),
}

impl Part<'_> {
    fn bytes(&self) -> &[u8] {
        match self {
            Part::Head(bytes) => bytes,
            Part::Bytes(bytes) => bytes,
        }
    }
}

/// What has to last from one piece to the next. It is in locked memory.
struct State {
    /// The start of a block that is not full yet.
    rest: [u8; BLOCK],
    rest_len: usize,
    /// The CRC and the length of what gzip compressed.
    crc: crc32fast::Hasher,
    len: u32,
}

impl State {
    fn new() -> Self {
        Self {
            rest: [0; BLOCK],
            rest_len: 0,
            crc: crc32fast::Hasher::new(),
            len: 0,
        }
    }
}

/// The contents of a file, encrypted as they come.
struct Encrypted<'a> {
    file: &'a PayloadWriter,
    state: Kept<State>,
    out: Vec<u8>,
}

/// Writes a part of something to a buffer. The number says where the part
/// starts. It runs in [`run_and_wipe`].
type Source<'a> = &'a dyn Fn(usize, &mut [u8]) -> Result<(), Failed>;

impl Encrypted<'_> {
    /// Adds bytes that are no secret, and that gzip does not count.
    fn push(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.encrypt(bytes.len(), false, &|skip, piece| {
            copy(piece, bytes.split_at_checked(skip).ok_or(Failed::StreamEnd)?.1);
            Ok(())
        })
    }

    /// Adds `parts`, compressed if `gzip` says so. After the `last` ones the
    /// compressed data ends.
    fn push_plain(&mut self, gzip: bool, parts: &[Part<'_>], last: bool) -> Result<(), Error> {
        if !gzip {
            return parts.iter().try_for_each(|part| self.push(part.bytes()));
        }
        // It starts anew each time. What it wrote before is followed by
        // bytes that it does not know, so it must not refer to that.
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        let mut crc = crc32fast::Hasher::new();
        let mut len = 0u32;
        for part in parts {
            let bytes = part.bytes();
            encoder.write_all(bytes).map_err(|_| Error::Gzip)?;
            crc.update(bytes);
            len = len.wrapping_add(bytes.len() as u32);
        }
        let compressed = if last {
            encoder.finish()
        } else {
            // Up to a whole byte, and with no mark of the end.
            encoder.flush().map(|()| std::mem::take(encoder.get_mut()))
        };
        self.push(&Zeroizing::new(compressed.map_err(|_| Error::Gzip)?))?;
        let state = self.state.get();
        run_and_wipe(|| {
            state.crc.combine(&crc);
            state.len = state.len.wrapping_add(len);
            Ok(())
        })
    }

    /// Adds `len` bytes that are secret, as they are.
    fn push_secret(&mut self, gzip: bool, len: usize, source: Source<'_>) -> Result<(), Error> {
        if !gzip {
            return self.encrypt(len, false, source);
        }
        for from in (0..len).step_by(STORED) {
            let part = len.saturating_sub(from).min(STORED);
            let [a, b, ..] = length(part)?;
            // Not the last block, not compressed, its length, and that again
            // with all bits changed.
            self.push(&[0, a, b, !a, !b])?;
            self.encrypt(part, true, &|skip, piece| {
                source(from.saturating_add(skip), piece)
            })?;
        }
        Ok(())
    }

    /// Encrypts `len` bytes from `source`. What does not fill a block waits
    /// for the next call.
    fn encrypt(&mut self, len: usize, count: bool, source: Source<'_>) -> Result<(), Error> {
        for from in (0..len).step_by(STEP) {
            let len = len.saturating_sub(from).min(STEP);
            let state = self.state.get();
            let at = self.out.len();
            let whole = whole_blocks(state.rest_len.saturating_add(len));
            self.out.resize(at.saturating_add(whole), 0);
            let (before, mut out) = self.out.split_at_mut(at);
            let before = &*before;
            let file = self.file;
            run_and_wipe(|| {
                let mut cipher = Encryptor::new(file, before)?;
                let mut buffer = [0; PIECE];
                copy(&mut buffer, &state.rest);
                let mut used = state.rest_len;
                let mut done = 0usize;
                while done < len {
                    let (_, room) = buffer.split_at_mut_checked(used).ok_or(Failed::StreamEnd)?;
                    let (new, _) = room.split_at_mut(len.saturating_sub(done).min(room.len()));
                    source(from.saturating_add(done), new)?;
                    if count {
                        state.crc.update(new);
                        state.len = state.len.wrapping_add(new.len() as u32);
                    }
                    done = done.saturating_add(new.len());
                    used = used.saturating_add(new.len());

                    let full = whole_blocks(used);
                    let (blocks, _) = buffer.split_at_mut(full);
                    cipher.apply(blocks)?;
                    let (to, rest) = out.split_at_mut_checked(full).ok_or(Failed::StreamEnd)?;
                    copy(to, blocks);
                    out = rest;
                    buffer.copy_within(full..used, 0);
                    used = used.saturating_sub(full);
                }
                state.rest_len = used;
                copy(&mut state.rest, &buffer);
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Ends the gzip stream if there is one, and encrypts the last block.
    fn finish(&mut self, gzip: bool) -> Result<(), Error> {
        let state = self.state.get();
        let trailer = if gzip { 8 } else { 0 };
        let used = state.rest_len.saturating_add(trailer);
        let end = if self.file.cipher.has_blocks() {
            // Always at least one byte.
            whole_blocks(used).saturating_add(BLOCK)
        } else {
            used
        };
        let at = self.out.len();
        self.out.resize(at.saturating_add(end), 0);
        let (before, out) = self.out.split_at_mut(at);
        let before = &*before;
        run_and_wipe(|| {
            // What is not written over is what fills up the last block.
            let mut buffer = [end.saturating_sub(used) as u8; 2 * BLOCK];
            copy(&mut buffer, state.rest.split_at(state.rest_len).0);
            if gzip {
                let (crc, len) = (state.crc.clone().finalize(), state.len);
                let (_, to) = buffer.split_at_mut(state.rest_len);
                copy(to, &crc.to_le_bytes());
                copy(to.split_at_mut(4).1, &len.to_le_bytes());
            }
            let (last, _) = buffer.split_at_mut_checked(end).ok_or(Failed::StreamEnd)?;
            Encryptor::new(self.file, before)?.apply(last)?;
            copy(out, last);
            Ok(())
        })
    }
}

/// The state of a new file's cipher. It holds the key: use it in
/// [`run_and_wipe`] only.
#[allow(clippy::large_enum_variant)] // It must not go to the heap.
enum Encryptor {
    Aes256(cbc::Encryptor<Aes256>),
    Twofish(cbc::Encryptor<Twofish>),
    ChaCha20(chacha20::ChaCha20),
}

impl Encryptor {
    /// Goes on after `before`, all that was encrypted so far.
    #[inline(never)]
    fn new(file: &PayloadWriter, before: &[u8]) -> Result<Self, Failed> {
        let key = file.keys.outer();
        // Each block is mixed with the one before.
        let iv = match before.last_chunk::<BLOCK>() {
            Some(last) if file.cipher.has_blocks() => last,
            _ => file.iv(),
        };
        let wrong = |_| Failed::Padding;
        Ok(match file.cipher {
            OuterCipher::Aes256 => Encryptor::Aes256(cbc::Encryptor::new_from_slices(key, iv).map_err(wrong)?),
            OuterCipher::Twofish => {
                Encryptor::Twofish(cbc::Encryptor::new_from_slices(key, iv).map_err(wrong)?)
            }
            OuterCipher::ChaCha20 => {
                let mut cipher = chacha20::ChaCha20::new_from_slices(key, iv).map_err(wrong)?;
                cipher.try_seek(before.len()).map_err(|_| Failed::StreamEnd)?;
                Encryptor::ChaCha20(cipher)
            }
        })
    }

    #[inline(never)]
    fn apply(&mut self, piece: &mut [u8]) -> Result<(), Failed> {
        if let Encryptor::ChaCha20(cipher) = self {
            return cipher.try_apply_keystream(piece).map_err(|_| Failed::StreamEnd);
        }
        let (blocks, rest) = Array::<u8, U16>::slice_as_chunks_mut(piece);
        match self {
            _ if !rest.is_empty() => return Err(Failed::Padding),
            Encryptor::Aes256(cipher) => cipher.encrypt_blocks(blocks),
            Encryptor::Twofish(cipher) => cipher.encrypt_blocks(blocks),
            Encryptor::ChaCha20(_) => {}
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;
    use crate::keys::tests::TRANSFORMED;
    use crate::read::tests::{opened, text, CIPHERS};
    use crate::{Encoding, StreamKey};
    use cbc::cipher::{block_padding::Pkcs7, BlockModeDecrypt};
    use sha2::{Digest, Sha256};
    use std::io::Read;
    use std::sync::Arc;
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    const STREAMS: [Option<Cipher>; 3] = [Some(Cipher::ChaCha20), Some(Cipher::Salsa20), None];

    /// Decrypts and decompresses the plain way.
    fn payload(seed: &[u8], cipher: OuterCipher, iv: &[u8], gzip: bool, data: &[u8]) -> Vec<u8> {
        let key = Sha256::digest([seed, TRANSFORMED].concat());
        let data = match cipher {
            OuterCipher::Aes256 => cbc::Decryptor::<Aes256>::new_from_slices(&key, iv)
                .unwrap()
                .decrypt_padded_vec::<Pkcs7>(data)
                .unwrap(),
            OuterCipher::Twofish => cbc::Decryptor::<Twofish>::new_from_slices(&key, iv)
                .unwrap()
                .decrypt_padded_vec::<Pkcs7>(data)
                .unwrap(),
            OuterCipher::ChaCha20 => {
                let mut data = data.to_vec();
                chacha20::ChaCha20::new_from_slices(&key, iv)
                    .unwrap()
                    .apply_keystream(&mut data);
                data
            }
        };
        if !gzip {
            return data;
        }
        let mut out = Vec::new();
        let mut rest = &data[..];
        flate2::bufread::GzDecoder::new(&mut rest)
            .read_to_end(&mut out)
            .unwrap();
        assert!(rest.is_empty(), "something is after the gzip stream");
        out
    }

    /// Writes a file, checks each byte of what is in it, and reads it back.
    fn round_trip(
        cipher: OuterCipher,
        stream: Option<Cipher>,
        gzip: bool,
        attachments: &[(bool, Vec<u8>)],
        xml: &[u8],
    ) {
        let mut writer = PayloadWriter::new(TRANSFORMED, cipher, stream).unwrap();
        let value = SealedValue::seal(b"a value").unwrap();
        let sealed = writer.stream().map(|s| s.append(&value).unwrap());
        assert_eq!(sealed.is_some(), stream.is_some());
        let inner_key = writer.stream().map(|s| s.inner_key().expose().to_vec());
        let (seed, iv) = (writer.seed().to_vec(), writer.iv().to_vec());
        let mac = writer.header_mac(b"the header").unwrap();

        let owned: Vec<_> = attachments
            .iter()
            .map(|(protected, bytes)| protected.then(|| SealedValue::seal(bytes).unwrap()))
            .collect();
        let new: Vec<_> = owned
            .iter()
            .zip(attachments)
            .map(|(sealed, (_, bytes))| match sealed {
                Some(value) => NewAttachment::Sealed(value),
                None => NewAttachment::Plain(bytes),
            })
            .collect();
        let blocks = writer.write(gzip, &new, xml).unwrap();

        let keys = FileKeys::new(&seed, TRANSFORMED).unwrap();
        assert!(keys.check_header(b"the header", &mac).unwrap());
        let data = keys.read_blocks(&blocks, &|| true).unwrap();
        assert!(blocks.ends_with(&[0; 4]), "no empty block at the end");

        let field = |kind: u8, parts: &[&[u8]]| {
            let len: usize = parts.iter().map(|p| p.len()).sum();
            [&[kind][..], &(len as u32).to_le_bytes(), &parts.concat()].concat()
        };
        let id: u32 = match stream {
            None => 0,
            Some(Cipher::Salsa20) => 2,
            Some(Cipher::ChaCha20) => 3,
        };
        let mut expected = field(1, &[&id.to_le_bytes()]);
        expected.extend(field(2, &[inner_key.as_deref().unwrap_or(&[0])]));
        for (protected, bytes) in attachments {
            expected.extend(field(3, &[&[u8::from(*protected)], bytes]));
        }
        expected.extend(field(0, &[]));
        expected.extend(xml);
        assert!(payload(&seed, cipher, &iv, gzip, &data) == expected);

        let encoding = Encoding {
            cipher,
            iv: &iv,
            gzip,
        };
        let read = keys.read_payload(encoding, &data, &|| true).unwrap();
        assert!(*read.xml == xml);
        assert!(opened(&read.attachments) == attachments);
        assert_eq!(read.key.as_ref().map(StreamKey::cipher), stream);
        if let (Some(key), Some(sealed)) = (read.key, sealed) {
            let back = SealedValue::from_file(&Arc::new(key), 0, sealed);
            assert!(back.is_same(&value).unwrap());
        }
    }

    #[test]
    fn every_kind_of_file_reads_back() {
        let attachments = [
            (false, text(700)),
            (true, text(100)),
            (true, Vec::new()),
            (false, Vec::new()),
            (true, text(17)),
        ];
        // Miri takes a minute for each.
        let (ciphers, streams) = if cfg!(miri) {
            (&CIPHERS[..1], &STREAMS[..1])
        } else {
            (&CIPHERS[..], &STREAMS[..])
        };
        for &cipher in ciphers {
            for &stream in streams {
                for gzip in [false, true] {
                    round_trip(cipher, stream, gzip, &attachments, &text(5000));
                    round_trip(cipher, stream, gzip, &[], b"");
                }
            }
        }
    }

    #[test]
    #[cfg(not(miri))]
    fn files_of_every_length_read_back() {
        let stream = Some(Cipher::ChaCha20);
        for cipher in [OuterCipher::Aes256, OuterCipher::ChaCha20] {
            let long = [PIECE, STEP, STEP + PIECE + 1, 3 * STEP];
            for len in (0..40).chain(long) {
                round_trip(cipher, stream, false, &[], &text(len));
            }
            for len in [PIECE - 1, STORED - 1, STORED, STORED + 1, STEP + 3] {
                for gzip in [false, true] {
                    round_trip(cipher, stream, gzip, &[(true, text(len))], b"<xml/>");
                }
            }
        }
    }

    #[test]
    fn two_files_share_no_key() {
        let new = || PayloadWriter::new(TRANSFORMED, OuterCipher::Aes256, STREAMS[0]).unwrap();
        let (mut a, mut b) = (new(), new());
        assert_ne!(a.seed(), b.seed());
        assert_ne!(a.iv(), b.iv());
        assert_eq!((a.seed().len(), a.iv().len()), (32, 16));
        assert!(a.keys.outer() != b.keys.outer());
        let key = |w: &mut PayloadWriter| w.stream().unwrap().inner_key().expose().to_vec();
        assert!(key(&mut a) != key(&mut b));
        let printed = format!("{a:?}");
        assert_eq!(printed.matches("[REDACTED]").count(), 3, "{printed}");
    }

    #[test]
    #[cfg(not(miri))]
    fn plain_text_is_compressed_and_a_secret_is_not() {
        let len = |attachment: (bool, Vec<u8>)| {
            let sealed = SealedValue::seal(&attachment.1).unwrap();
            let new = if attachment.0 {
                NewAttachment::Sealed(&sealed)
            } else {
                NewAttachment::Plain(&attachment.1)
            };
            let writer = PayloadWriter::new(TRANSFORMED, OuterCipher::Aes256, None).unwrap();
            writer.write(true, &[new], b"").unwrap().len()
        };
        assert!(len((false, text(20_000))) < 10_000);
        assert!(len((true, text(20_000))) > 20_000);
    }

    #[test]
    fn a_length_over_32_bits_is_an_error() {
        assert_eq!(length(0x0102_0304).unwrap(), [4, 3, 2, 1]);
        #[cfg(target_pointer_width = "64")]
        assert!(matches!(length(1 << 32), Err(Error::TooLong)));
    }
}
