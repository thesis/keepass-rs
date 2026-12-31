//! Reads what a KDBX4 file has inside its blocks.
//!
//! ```text
//!   ciphertext --> decrypt --> decompress --> inner header, XML
//!                  4 kB        32 kB          |         |
//!                                             |         +--> XML
//!                                             +--> attachments
//!                                             +--> inner key, only hashed
//! ```
//!
//! All but the ends of the arrows out is in locked memory. The inner key
//! opens the protected values, which are still encrypted in the XML. The
//! attachments have no such second layer, so a protected one is encrypted
//! again before it leaves.

use aes::Aes256;
use cbc::cipher::consts::U16;
use cbc::cipher::{Array, BlockModeDecrypt};
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use miniz_oxide::inflate::core::inflate_flags::TINFL_FLAG_HAS_MORE_INPUT;
use miniz_oxide::inflate::core::{decompress, DecompressorOxide};
use miniz_oxide::inflate::TINFLStatus;
use sha2::{Digest, Sha256, Sha512};
use twofish::Twofish;
use zeroize::Zeroizing;

use crate::backend::run_and_wipe;
use crate::kept::Kept;
use crate::keys::{FileKeys, STEP};
use crate::value::{copy, Fresh};
use crate::{Cipher, Error, Failed, SealedValue, StreamKey};

/// How much is decrypted at once.
const PIECE: usize = 4 << 10;
/// How far back compressed data can refer to.
const WINDOW: usize = 32 << 10;
/// How much of a protected attachment is encrypted again at once.
const SEAL: usize = 1 << 10;
/// The longest name or comment in a gzip header.
const LONGEST_TEXT: u32 = 65535;

/// The cipher of a whole KDBX4 file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OuterCipher {
    Aes256,
    Twofish,
    ChaCha20,
}

impl OuterCipher {
    pub(crate) fn iv_len(self) -> usize {
        match self {
            OuterCipher::Aes256 | OuterCipher::Twofish => 16,
            OuterCipher::ChaCha20 => 12,
        }
    }

    /// Whether it takes whole blocks of 16 bytes, so that the last one is
    /// filled up.
    pub(crate) fn has_blocks(self) -> bool {
        self != OuterCipher::ChaCha20
    }
}

/// How the contents of a file are encrypted and compressed. Its header says
/// all of it.
#[derive(Clone, Copy, Debug)]
pub struct Encoding<'a> {
    pub cipher: OuterCipher,
    pub iv: &'a [u8],
    pub gzip: bool,
}

/// What was inside the blocks of a file.
pub struct Payload {
    /// The key for the protected values in the XML. Without one they are
    /// there as they are.
    pub key: Option<StreamKey>,
    pub attachments: Vec<Attachment>,
    /// Wiped when it is dropped. It has no protected value in the clear, but
    /// user names and notes are in it.
    pub xml: Zeroizing<Vec<u8>>,
}

/// An attachment of a file.
#[derive(Debug)]
pub enum Attachment {
    Plain(Vec<u8>),
    /// One that the file marks as protected.
    Sealed(SealedValue),
}

impl FileKeys {
    /// Decrypts and decompresses `data`, which [`read_blocks`] returned, and
    /// takes it apart.
    ///
    /// `go_on` is asked before each piece, of a megabyte at most. When it
    /// says no, this ends with [`Error::Cancelled`].
    ///
    /// [`read_blocks`]: Self::read_blocks
    pub fn read_payload(
        &self,
        encoding: Encoding<'_>,
        data: &[u8],
        go_on: &dyn Fn() -> bool,
    ) -> Result<Payload, Error> {
        if encoding.iv.len() != encoding.cipher.iv_len() {
            return Err(Error::Iv);
        }
        if encoding.cipher.has_blocks() && (data.is_empty() || !data.len().is_multiple_of(16)) {
            return Err(Error::Padding);
        }
        let file = File {
            keys: self,
            encoding,
            data,
        };
        let mut state = Kept::new(State::new())?;
        // Most of the memory is for this, so a file without compression can
        // be read where little can be locked.
        let mut inflate = encoding.gzip.then(|| Kept::new(Inflate::new())).transpose()?;
        let mut attachments = Vec::new();
        let mut xml = Zeroizing::new(Vec::new());
        // What is being copied out: the attachment in front, or the XML.
        let mut open: Option<Open> = None;
        let mut in_xml = false;
        // Text shrinks to a quarter or so when it is compressed.
        let first = data.len().saturating_mul(4);
        loop {
            if !go_on() {
                return Err(Error::Cancelled);
            }
            let mut none = Vec::new();
            let (to, limit, seal) = match &mut open {
                Some(Open { bytes, len, seal }) => (bytes, *len, seal.as_ref()),
                None if in_xml => (&mut *xml, usize::MAX, None),
                None => (&mut none, 0, None),
            };
            let from = to.len();
            let step = first.max(from).clamp(PIECE, STEP);
            grow(to, from.saturating_add(step).min(limit));
            let (_, out) = to.split_at_mut(from);
            let inflate = inflate.as_mut().map(Kept::get);
            run_and_wipe(|| state.get().step(&file, inflate, out, seal, from))?;
            let state = state.get();
            to.truncate(from.saturating_add(state.made));
            match state.stopped {
                Stopped::Pause => {}
                Stopped::Attachment { protected, len } => {
                    let seal = protected.then(Fresh::new).transpose()?;
                    let bytes = Vec::new();
                    open = Some(Open { bytes, len, seal });
                }
                Stopped::AttachmentEnd => {
                    if let Some(open) = open.take() {
                        attachments.push(match open.seal {
                            Some(seal) => Attachment::Sealed(seal.value(open.bytes)),
                            None => Attachment::Plain(open.bytes),
                        });
                    }
                }
                Stopped::UnknownStream(id) => return Err(Error::InnerCipher(id)),
                Stopped::Xml => in_xml = true,
                Stopped::End => break,
            }
        }
        Ok(Payload {
            key: self.stream_key(&mut state)?,
            attachments,
            xml,
        })
    }

    /// The key of the inner stream, from the hashes of what the inner header
    /// has for it.
    fn stream_key(&self, state: &mut Kept<State>) -> Result<Option<StreamKey>, Error> {
        let state = state.get();
        let cipher = match state.stream {
            _ if !state.has_key => return Err(Error::InnerHeader),
            None => return Err(Error::InnerHeader),
            Some(None) => return Ok(None),
            Some(Some(cipher)) => cipher,
        };
        let key = StreamKey::filled(cipher, |to| {
            match cipher {
                Cipher::Salsa20 => copy(to, &std::mem::take(&mut state.short_hash).finalize()),
                Cipher::ChaCha20 => copy(to, &std::mem::take(&mut state.long_hash).finalize()),
            }
            Ok(())
        })?;
        Ok(Some(key))
    }
}

/// Adds zeros up to `len`, and leaves no copy behind when the bytes move.
pub(crate) fn grow(bytes: &mut Vec<u8>, len: usize) {
    if len > bytes.capacity() {
        let mut longer = Vec::with_capacity(len.max(bytes.capacity().saturating_mul(2)));
        longer.extend_from_slice(bytes);
        drop(Zeroizing::new(std::mem::replace(bytes, longer)));
    }
    bytes.resize(len, 0);
}

/// An attachment that is not complete.
struct Open {
    bytes: Vec<u8>,
    /// How long it will be.
    len: usize,
    /// For a protected one, what it is encrypted with.
    seal: Option<Fresh>,
}

struct File<'a> {
    keys: &'a FileKeys,
    encoding: Encoding<'a>,
    data: &'a [u8],
}

/// Why the work on a file stopped.
#[derive(Clone, Copy)]
enum Stopped {
    /// It was enough for one time, or there is no more room.
    Pause,
    /// An attachment starts here.
    Attachment {
        protected: bool,
        len: usize,
    },
    AttachmentEnd,
    /// The inner header names a cipher that is not known.
    UnknownStream(u32),
    /// The XML starts here.
    Xml,
    /// The file is read.
    End,
}

/// What is next in the inner header, and how much of it.
#[derive(Clone, Copy)]
enum Field {
    /// The kind and the length of a field.
    Head,
    Stream(usize),
    Key(usize),
    /// The byte in front of an attachment, which says if it is protected.
    Flags(usize),
    Attachment(usize),
    Last(usize),
    Xml,
}

/// What is next in the gzip stream.
#[derive(Clone, Copy, PartialEq)]
enum Gzip {
    Fixed,
    ExtraLen,
    Extra,
    Name,
    Comment,
    HeaderCrc,
    Data,
    Trailer,
    Done,
}

/// All that has to last from one step to the next. It is in locked memory.
struct State {
    /// How much of the file was decrypted.
    at: usize,
    /// The last piece of it, and the part that was not used yet.
    piece: [u8; PIECE],
    piece_from: usize,
    piece_to: usize,

    gzip: Gzip,
    /// The CRC and the length: first of the gzip header, then of the data.
    crc: crc32fast::Hasher,
    len: u32,
    /// The gzip field that is being read, and how much of it there is.
    small: [u8; 10],
    small_len: u32,
    gzip_flags: u8,
    extra_len: u32,

    field: Field,
    head: [u8; 5],
    head_len: usize,
    /// The cipher of the inner stream. Inside is nothing if the protected
    /// values are not encrypted.
    stream: Option<Option<Cipher>>,
    has_key: bool,
    /// The inner key so far. Which hash is the right one depends on a field
    /// that can come later.
    short_hash: Sha256,
    long_hash: Sha512,

    /// How much the last step wrote, and why it stopped.
    made: usize,
    stopped: Stopped,
}

/// What a compressed file needs too, also in locked memory.
struct Inflate {
    state: DecompressorOxide,
    /// The last of what was decompressed, and the part that was not used
    /// yet.
    window: [u8; WINDOW],
    from: usize,
    to: usize,
}

impl Inflate {
    fn new() -> Self {
        Self {
            state: DecompressorOxide::new(),
            window: [0; WINDOW],
            from: 0,
            to: 0,
        }
    }
}

impl State {
    fn new() -> Self {
        Self {
            at: 0,
            piece: [0; PIECE],
            piece_from: 0,
            piece_to: 0,
            gzip: Gzip::Fixed,
            crc: crc32fast::Hasher::new(),
            len: 0,
            small: [0; 10],
            small_len: 0,
            gzip_flags: 0,
            extra_len: 0,
            field: Field::Head,
            head: [0; 5],
            head_len: 0,
            stream: None,
            has_key: false,
            short_hash: Sha256::new(),
            long_hash: Sha512::new(),
            made: 0,
            stopped: Stopped::Pause,
        }
    }

    /// Goes on with the file, until there is something for the caller to do.
    /// Attachments and XML go to `out`, the former encrypted with `seal` if
    /// there is one. `skip` bytes of it went out before.
    ///
    /// Call it in [`run_and_wipe`] only.
    #[inline(never)]
    fn step(
        &mut self,
        file: &File<'_>,
        mut inflate: Option<&mut Inflate>,
        mut out: &mut [u8],
        seal: Option<&Fresh>,
        skip: usize,
    ) -> Result<(), Failed> {
        self.made = 0;
        if let Field::Attachment(0) = self.field {
            // The caller heard of its start.
            self.field = Field::Head;
            return self.stop(Stopped::AttachmentEnd);
        }
        let mut cipher = Decryptor::new(file, self.at)?;
        let mut left = STEP;
        loop {
            let ready = match &inflate {
                Some(inflate) => inflate.window.get(inflate.from..inflate.to),
                None => self.piece.get(self.piece_from..self.piece_to),
            };
            let ready = ready.ok_or(Failed::InnerHeader)?;
            if ready.is_empty() {
                if left == 0 {
                    return self.stop(Stopped::Pause);
                }
                let more = match &mut inflate {
                    Some(inflate) => self.decompress(file, inflate, &mut cipher)?,
                    None => self.decrypt(file, &mut cipher)?,
                };
                let Some(made) = more else {
                    return match self.field {
                        Field::Xml => self.stop(Stopped::End),
                        _ => Err(Failed::InnerHeader),
                    };
                };
                left = left.saturating_sub(made.max(PIECE));
                continue;
            }

            let some = |left: usize| ready.split_at(left.min(ready.len())).0;
            let used = match self.field {
                Field::Head => {
                    let (byte, _) = ready.split_at(1);
                    copy(self.head.split_at_mut(self.head_len).1, byte);
                    self.head_len = self.head_len.saturating_add(1);
                    1
                }
                Field::Stream(left) => {
                    let used = some(left);
                    // Of a longer one only the first four bytes count.
                    for byte in used {
                        if let Some(to) = self.head.get_mut(self.head_len) {
                            *to = *byte;
                        }
                        self.head_len = self.head_len.saturating_add(1);
                    }
                    used.len()
                }
                Field::Key(left) => {
                    let used = some(left);
                    self.short_hash.update(used);
                    self.long_hash.update(used);
                    used.len()
                }
                Field::Flags(_) => {
                    self.head_len = usize::from(ready.first().is_some_and(|b| b & 1 != 0));
                    1
                }
                Field::Attachment(_) | Field::Xml => {
                    if out.is_empty() {
                        return self.stop(Stopped::Pause);
                    }
                    let used = ready.len().min(out.len());
                    let used = if seal.is_some() { used.min(SEAL) } else { used };
                    let (from, (to, rest)) = (ready.split_at(used).0, out.split_at_mut(used));
                    match seal {
                        None => copy(to, from),
                        Some(seal) => {
                            let mut buffer = [0; SEAL];
                            let (piece, _) = buffer.split_at_mut(used);
                            copy(piece, from);
                            seal.apply(skip.saturating_add(self.made), piece)?;
                            copy(to, piece);
                        }
                    }
                    out = rest;
                    self.made = self.made.saturating_add(used);
                    used
                }
                Field::Last(left) => some(left).len(),
            };
            match &mut inflate {
                Some(inflate) => inflate.from = inflate.from.saturating_add(used),
                None => self.piece_from = self.piece_from.saturating_add(used),
            }
            if let Some(stopped) = self.advance(used)? {
                return self.stop(stopped);
            }
        }
    }

    fn stop(&mut self, why: Stopped) -> Result<(), Failed> {
        self.stopped = why;
        Ok(())
    }

    /// Counts `used` bytes of the field, and goes to the next one after the
    /// last. Returns what the caller has to know of that.
    fn advance(&mut self, used: usize) -> Result<Option<Stopped>, Failed> {
        let (kind, left) = match self.field {
            Field::Head if self.head_len < self.head.len() => return Ok(None),
            Field::Head => {
                self.head_len = 0;
                let [kind, len @ ..] = self.head;
                let len = u32::from_le_bytes(len);
                let len = usize::try_from(len).map_err(|_| Failed::InnerHeader)?;
                self.field = match kind {
                    0 => Field::Last(len),
                    1 if len >= 4 => Field::Stream(len),
                    2 => {
                        // Of two keys the last one counts.
                        self.short_hash = Sha256::new();
                        self.long_hash = Sha512::new();
                        self.has_key = true;
                        Field::Key(len)
                    }
                    3 if len >= 1 => Field::Flags(len),
                    _ => return Err(Failed::InnerHeader),
                };
                if len > 0 {
                    return Ok(None);
                }
                (self.field, 0)
            }
            Field::Stream(left) => (Field::Stream(left.saturating_sub(used)), left),
            Field::Key(left) => (Field::Key(left.saturating_sub(used)), left),
            Field::Attachment(left) => (Field::Attachment(left.saturating_sub(used)), left),
            Field::Last(left) => (Field::Last(left.saturating_sub(used)), left),
            Field::Flags(len) => {
                let protected = self.head_len == 1;
                self.head_len = 0;
                let len = len.saturating_sub(1);
                self.field = Field::Attachment(len);
                return Ok(Some(Stopped::Attachment { protected, len }));
            }
            Field::Xml => return Ok(None),
        };
        self.field = kind;
        if left > used {
            return Ok(None);
        }
        self.field = Field::Head;
        Ok(match kind {
            Field::Stream(_) => {
                let [a, b, c, d, _] = self.head;
                self.head_len = 0;
                self.stream = Some(match u32::from_le_bytes([a, b, c, d]) {
                    0 => None,
                    2 => Some(Cipher::Salsa20),
                    3 => Some(Cipher::ChaCha20),
                    other => return Ok(Some(Stopped::UnknownStream(other))),
                });
                None
            }
            Field::Attachment(_) => Some(Stopped::AttachmentEnd),
            Field::Last(_) => {
                self.field = Field::Xml;
                Some(Stopped::Xml)
            }
            _ => None,
        })
    }

    /// Decrypts the next piece. Returns how long it is, or nothing at the end
    /// of the file.
    fn decrypt(&mut self, file: &File<'_>, cipher: &mut Decryptor) -> Result<Option<usize>, Failed> {
        let Some((_, rest)) = file.data.split_at_checked(self.at) else {
            return Err(Failed::InnerHeader);
        };
        let from = rest.split_at(rest.len().min(PIECE)).0;
        if from.is_empty() {
            return Ok(None);
        }
        let (piece, _) = self.piece.split_at_mut(from.len());
        copy(piece, from);
        cipher.apply(piece)?;
        self.at = self.at.saturating_add(from.len());
        self.piece_from = 0;
        self.piece_to = if self.at == file.data.len() && file.encoding.cipher.has_blocks() {
            unpadded_len(piece).ok_or(Failed::Padding)?
        } else {
            from.len()
        };
        Ok(Some(from.len()))
    }

    /// Goes on with the gzip stream. Returns how much came of it, or nothing
    /// at the end of the file.
    fn decompress(
        &mut self,
        file: &File<'_>,
        inflate: &mut Inflate,
        cipher: &mut Decryptor,
    ) -> Result<Option<usize>, Failed> {
        if self.piece_from == self.piece_to || self.gzip == Gzip::Done {
            // Nothing after the end counts, but it has to be decrypted: the
            // last block shows whether the file is whole.
            let more = self.decrypt(file, cipher)?;
            match self.gzip {
                Gzip::Done => return Ok(more.map(|_| 0)),
                Gzip::Data => {}
                _ if more.is_none() => return Err(Failed::Gzip),
                _ => {}
            }
        }
        let ready = self
            .piece
            .get(self.piece_from..self.piece_to)
            .ok_or(Failed::Gzip)?;
        if self.gzip != Gzip::Data {
            if let Some(byte) = ready.first() {
                let byte = *byte;
                self.piece_from = self.piece_from.saturating_add(1);
                self.around_data(byte)?;
            }
            return Ok(Some(0));
        }

        let more = self.at < file.data.len();
        let flags = if more { TINFL_FLAG_HAS_MORE_INPUT } else { 0 };
        // All that was in the window is used, so this can write over it.
        let from = inflate.to % WINDOW;
        let (status, read, made) = decompress(&mut inflate.state, ready, &mut inflate.window, from, flags);
        self.piece_from = self.piece_from.saturating_add(read);
        inflate.from = from;
        inflate.to = from.saturating_add(made);
        let new = inflate.window.get(inflate.from..inflate.to).ok_or(Failed::Gzip)?;
        self.crc.update(new);
        self.len = self.len.wrapping_add(made as u32);
        match status {
            TINFLStatus::Done => {
                self.gzip = Gzip::Trailer;
                self.small_len = 0;
            }
            TINFLStatus::HasMoreOutput if made > 0 => {}
            TINFLStatus::NeedsMoreInput if more => {}
            _ => return Err(Failed::Gzip),
        }
        Ok(Some(made))
    }

    /// Takes one byte of the gzip header or of what follows the data.
    fn around_data(&mut self, byte: u8) -> Result<(), Failed> {
        let count = self.small_len;
        self.small_len = count.saturating_add(1);
        if let Some(to) = usize::try_from(count).ok().and_then(|i| self.small.get_mut(i)) {
            *to = byte;
        }
        let whole = match self.gzip {
            Gzip::Fixed => self.small_len == 10,
            Gzip::ExtraLen | Gzip::HeaderCrc => self.small_len == 2,
            Gzip::Extra => self.small_len == self.extra_len,
            Gzip::Name | Gzip::Comment if count == LONGEST_TEXT && byte != 0 => return Err(Failed::Gzip),
            Gzip::Name | Gzip::Comment => byte == 0,
            Gzip::Trailer => self.small_len == 8,
            Gzip::Data | Gzip::Done => return Err(Failed::Gzip),
        };
        let before = self.crc.clone();
        if !matches!(self.gzip, Gzip::Trailer | Gzip::HeaderCrc) {
            self.crc.update(&[byte]);
        }
        if !whole {
            return Ok(());
        }
        let [a, b, c, d, e, f, g, h, ..] = self.small;
        self.small_len = 0;
        match self.gzip {
            Gzip::Fixed => {
                // The two that mark a gzip stream, the one method there is,
                // and no flag that is not known.
                if [a, b, c] != [0x1f, 0x8b, 8] || d & 0xe0 != 0 {
                    return Err(Failed::Gzip);
                }
                self.gzip_flags = d;
            }
            Gzip::ExtraLen => self.extra_len = u32::from(u16::from_le_bytes([a, b])),
            Gzip::HeaderCrc => {
                let crc = before.finalize().to_le_bytes();
                if !crc.starts_with(&[a, b]) {
                    return Err(Failed::Gzip);
                }
            }
            Gzip::Trailer => {
                let good = before.finalize() == u32::from_le_bytes([a, b, c, d])
                    && self.len == u32::from_le_bytes([e, f, g, h]);
                self.gzip = Gzip::Done;
                return if good { Ok(()) } else { Err(Failed::Gzip) };
            }
            _ => {}
        }
        self.gzip = self.next_in_header();
        if self.gzip == Gzip::Data {
            self.crc = crc32fast::Hasher::new();
        }
        Ok(())
    }

    /// The part of the gzip header that follows the one just read. Its flags
    /// say which ones it has.
    fn next_in_header(&self) -> Gzip {
        let has = |flag: u8| self.gzip_flags & flag != 0;
        let mut next = self.gzip;
        loop {
            let found;
            (next, found) = match next {
                Gzip::Fixed => (Gzip::ExtraLen, has(4)),
                Gzip::ExtraLen => (Gzip::Extra, has(4) && self.extra_len > 0),
                Gzip::Extra => (Gzip::Name, has(8)),
                Gzip::Name => (Gzip::Comment, has(16)),
                Gzip::Comment => (Gzip::HeaderCrc, has(2)),
                _ => (Gzip::Data, true),
            };
            if found {
                return next;
            }
        }
    }
}

/// The length of the last blocks of a file without what they were filled up
/// with: so many bytes of that number.
fn unpadded_len(last: &[u8]) -> Option<usize> {
    let count = *last.last()?;
    let len = last.len().checked_sub(usize::from(count))?;
    let (_, padding) = last.split_at_checked(len)?;
    ((1..=16).contains(&count) && padding.iter().all(|b| *b == count)).then_some(len)
}

/// The state of a file's cipher. It holds the key: use it in
/// [`run_and_wipe`] only.
#[allow(clippy::large_enum_variant)] // It must not go to the heap.
enum Decryptor {
    Aes256(cbc::Decryptor<Aes256>),
    Twofish(cbc::Decryptor<Twofish>),
    ChaCha20(chacha20::ChaCha20),
}

impl Decryptor {
    /// Starts `at` bytes into the file, which must be a whole number of
    /// blocks.
    #[inline(never)]
    fn new(file: &File<'_>, at: usize) -> Result<Self, Failed> {
        let key = file.keys.outer();
        // Each block is mixed with the one before.
        let iv = match at.checked_sub(16) {
            Some(before) if file.encoding.cipher.has_blocks() => file.data.get(before..at),
            _ => Some(file.encoding.iv),
        };
        let iv = iv.ok_or(Failed::Padding)?;
        let wrong = |_| Failed::Padding;
        Ok(match file.encoding.cipher {
            OuterCipher::Aes256 => Decryptor::Aes256(cbc::Decryptor::new_from_slices(key, iv).map_err(wrong)?),
            OuterCipher::Twofish => {
                Decryptor::Twofish(cbc::Decryptor::new_from_slices(key, iv).map_err(wrong)?)
            }
            OuterCipher::ChaCha20 => {
                let mut cipher = chacha20::ChaCha20::new_from_slices(key, iv).map_err(wrong)?;
                cipher.try_seek(at).map_err(|_| Failed::StreamEnd)?;
                Decryptor::ChaCha20(cipher)
            }
        })
    }

    #[inline(never)]
    fn apply(&mut self, piece: &mut [u8]) -> Result<(), Failed> {
        if let Decryptor::ChaCha20(cipher) = self {
            return cipher.try_apply_keystream(piece).map_err(|_| Failed::StreamEnd);
        }
        let (blocks, rest) = Array::<u8, U16>::slice_as_chunks_mut(piece);
        match self {
            _ if !rest.is_empty() => return Err(Failed::Padding),
            Decryptor::Aes256(cipher) => cipher.decrypt_blocks(blocks),
            Decryptor::Twofish(cipher) => cipher.decrypt_blocks(blocks),
            Decryptor::ChaCha20(_) => {}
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
// Miri takes seconds for each file, so it runs only the tests that read few.
// Some items have no use but in the others.
#[cfg_attr(miri, allow(unused_imports, dead_code))]
pub(crate) mod tests {
    use super::*;
    use crate::keys::tests::{SEED, TRANSFORMED};
    use cbc::cipher::{block_padding::Pkcs7, BlockModeEncrypt};
    use flate2::{write::GzEncoder, Compression, GzBuilder};
    use shrouded::Expose;
    use std::cell::Cell;
    use std::io::Write;
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    pub(crate) const CIPHERS: [OuterCipher; 3] =
        [OuterCipher::Aes256, OuterCipher::Twofish, OuterCipher::ChaCha20];
    const INNER_KEY: &[u8] = b"an inner key";
    const YES: &dyn Fn() -> bool = &|| true;

    fn field(kind: u8, data: &[u8]) -> Vec<u8> {
        [&[kind][..], &(data.len() as u32).to_le_bytes(), data].concat()
    }

    /// An inner header with two attachments, then some XML.
    fn sample(xml: &[u8]) -> Vec<u8> {
        [
            field(1, &3u32.to_le_bytes()),
            field(2, INNER_KEY),
            field(3, b"\x00open"),
            field(3, b"\x01closed"),
            field(0, b""),
            xml.to_vec(),
        ]
        .concat()
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut to = GzEncoder::new(Vec::new(), Compression::default());
        to.write_all(data).unwrap();
        to.finish().unwrap()
    }

    fn encoding(cipher: OuterCipher, gzip: bool) -> Encoding<'static> {
        let iv = b"an initial value".split_at(cipher.iv_len()).0;
        Encoding { cipher, iv, gzip }
    }

    /// Encrypts the plain way.
    fn encrypt(encoding: Encoding<'_>, data: &[u8]) -> Vec<u8> {
        let key = Sha256::digest([SEED, TRANSFORMED].concat());
        match encoding.cipher {
            OuterCipher::Aes256 => cbc::Encryptor::<Aes256>::new_from_slices(&key, encoding.iv)
                .unwrap()
                .encrypt_padded_vec::<Pkcs7>(data),
            OuterCipher::Twofish => cbc::Encryptor::<Twofish>::new_from_slices(&key, encoding.iv)
                .unwrap()
                .encrypt_padded_vec::<Pkcs7>(data),
            OuterCipher::ChaCha20 => {
                let mut out = data.to_vec();
                chacha20::ChaCha20::new_from_slices(&key, encoding.iv)
                    .unwrap()
                    .apply_keystream(&mut out);
                out
            }
        }
    }

    fn read(encoding: Encoding<'_>, data: &[u8]) -> Result<Payload, Error> {
        FileKeys::new(SEED, TRANSFORMED)
            .unwrap()
            .read_payload(encoding, &encrypt(encoding, data), YES)
    }

    /// The encoding and the encrypted contents of a file with a protected
    /// attachment and some text.
    #[cfg(not(any(miri, target_arch = "wasm32")))]
    pub(crate) fn sample_file(cipher: OuterCipher, compress: bool) -> (Encoding<'static>, Vec<u8>) {
        let encoding = encoding(cipher, compress);
        let data = sample(&text(100_000));
        let data = if compress { gzip(&data) } else { data };
        (encoding, encrypt(encoding, &data))
    }

    /// Reads a payload that is not compressed.
    fn read_plain(data: &[u8]) -> Result<Payload, Error> {
        read(encoding(OuterCipher::ChaCha20, false), data)
    }

    /// Whether each attachment is protected, and what is in it.
    pub(crate) fn opened(attachments: &[Attachment]) -> Vec<(bool, Vec<u8>)> {
        let open = |a: &Attachment| match a {
            Attachment::Plain(bytes) => (false, bytes.clone()),
            Attachment::Sealed(value) => (true, value.reveal().unwrap().expose().to_vec()),
        };
        attachments.iter().map(open).collect()
    }

    /// Text that compresses, but not too well.
    pub(crate) fn text(len: usize) -> Vec<u8> {
        let words = (0u64..).flat_map(|i| {
            let hash = Sha256::digest((i / 3 * 3 + (i % 3) * 7).to_le_bytes());
            format!("<Value>{:x}</Value>\n", hash[0] as u16 * 77 + hash[1] as u16).into_bytes()
        });
        words.take(len).collect()
    }

    #[test]
    fn a_payload_comes_apart_in_every_encoding() {
        let lengths: &[usize] = if cfg!(miri) {
            &[100]
        } else {
            &[0, 1, PIECE - 80, PIECE, 3 * WINDOW + 5, 2 * STEP + 77]
        };
        for cipher in CIPHERS {
            for &len in lengths {
                let xml = text(len);
                for compress in [false, true] {
                    let data = sample(&xml);
                    let data = if compress { gzip(&data) } else { data };
                    let payload = read(encoding(cipher, compress), &data).unwrap();
                    assert!(*payload.xml == xml, "{cipher:?} {len} {compress}");
                    assert_eq!(
                        opened(&payload.attachments),
                        [(false, b"open".to_vec()), (true, b"closed".to_vec())]
                    );
                    // The key opens what the same key made the plain way does.
                    let key = std::sync::Arc::new(payload.key.unwrap());
                    let same = std::sync::Arc::new(StreamKey::new(Cipher::ChaCha20, INNER_KEY).unwrap());
                    let value = |key| SealedValue::from_file(key, 100, vec![7; 90]);
                    assert!(value(&key).is_same(&value(&same)).unwrap());
                }
            }
        }
    }

    #[test]
    #[cfg(not(miri))]
    fn attachments_of_every_length() {
        let big = STEP + SEAL + 3;
        let lengths = [0, 1, SEAL - 1, SEAL, SEAL + 1, big, 0];
        for protected in [false, true] {
            let mut data = [field(1, &3u32.to_le_bytes()), field(2, INNER_KEY)].concat();
            for len in lengths {
                data.extend(field(3, &[&[u8::from(protected)][..], &text(len)].concat()));
            }
            data.extend(field(0, b""));
            for compress in [false, true] {
                let data = if compress { gzip(&data) } else { data.clone() };
                let payload = read(encoding(OuterCipher::Aes256, compress), &data).unwrap();
                let expected: Vec<_> = lengths.iter().map(|len| (protected, text(*len))).collect();
                assert!(opened(&payload.attachments) == expected, "{compress}");
                assert!(payload.xml.is_empty());
            }
        }
    }

    #[test]
    #[cfg(not(miri))]
    fn inner_headers_that_other_programs_could_write() {
        let id = |id: u32| field(1, &id.to_le_bytes());
        let end = || [field(0, b""), b"<xml/>".to_vec()].concat();
        let opens = |data: Vec<u8>, cipher, inner_key: &[u8]| {
            let payload = read_plain(&data).unwrap();
            assert_eq!(*payload.xml, b"<xml/>");
            let key = std::sync::Arc::new(payload.key.unwrap());
            assert_eq!(key.cipher(), cipher);
            let same = std::sync::Arc::new(StreamKey::new(cipher, inner_key).unwrap());
            let value = |key| SealedValue::from_file(key, 0, vec![0; 32]);
            assert!(value(&key).is_same(&value(&same)).unwrap());
        };
        let long = text(3 * PIECE);
        for key in [&b""[..], b"k", INNER_KEY, &long] {
            opens([id(2), field(2, key), end()].concat(), Cipher::Salsa20, key);
            opens([field(2, key), id(3), end()].concat(), Cipher::ChaCha20, key);
        }
        // The last of two counts, and of an id the first four bytes.
        opens(
            [id(2), field(2, b"old"), field(2, b"new"), id(3), end()].concat(),
            Cipher::ChaCha20,
            b"new",
        );
        opens(
            [field(1, &[3, 0, 0, 0, 9]), field(2, b"k"), end()].concat(),
            Cipher::ChaCha20,
            b"k",
        );
        // The last field can have something in it.
        opens(
            [id(3), field(2, b"k"), field(0, b"123"), b"<xml/>".to_vec()].concat(),
            Cipher::ChaCha20,
            b"k",
        );
        // Values that are not encrypted.
        let payload = read_plain(&[id(0), field(2, b"k"), end()].concat()).unwrap();
        assert!(payload.key.is_none());
    }

    #[test]
    #[cfg(not(miri))]
    fn a_broken_inner_header_is_an_error() {
        let id = |id: u32| field(1, &id.to_le_bytes());
        for data in [
            [field(1, b"123"), field(2, b"k"), field(0, b"")].concat(),
            [id(3), field(3, b""), field(2, b"k"), field(0, b"")].concat(),
            [id(3), field(4, b"?"), field(2, b"k"), field(0, b"")].concat(),
            [id(3), field(0, b"")].concat(),
            [field(2, b"k"), field(0, b"")].concat(),
        ] {
            assert!(matches!(read_plain(&data), Err(Error::InnerHeader)), "{data:x?}");
        }
        let unknown = [id(9), field(2, b"k"), field(0, b"")].concat();
        assert!(matches!(read_plain(&unknown), Err(Error::InnerCipher(9))));
        // One that is known comes too late.
        let unknown = [id(9), id(3), field(2, b"k"), field(0, b"")].concat();
        assert!(matches!(read_plain(&unknown), Err(Error::InnerCipher(9))));
        // Cut off anywhere before the XML.
        let whole = sample(b"");
        for len in 0..whole.len() {
            let result = read_plain(&whole[..len]);
            assert!(matches!(result, Err(Error::InnerHeader)), "{len}");
        }
        read_plain(&whole).unwrap();
        // A length no file has.
        let long = [&[3][..], &u32::MAX.to_le_bytes(), b"\x01abc"].concat();
        assert!(matches!(read_plain(&long), Err(Error::InnerHeader)));
    }

    #[test]
    #[cfg(not(miri))]
    fn gzip_headers_that_other_programs_could_write() {
        let data = sample(b"<xml/>");
        // Each longer than a piece, so that they end in different ones.
        let long = vec![b'n'; PIECE + 9];
        for parts in 0..8 {
            let mut builder = GzBuilder::new().mtime(77);
            if parts & 1 != 0 {
                builder = builder.extra(if parts & 2 != 0 { long.clone() } else { Vec::new() });
            }
            if parts & 2 != 0 {
                builder = builder.filename(long.clone());
            }
            if parts & 4 != 0 {
                builder = builder.comment(long.clone());
            }
            let mut to = builder.write(Vec::new(), Compression::fast());
            to.write_all(&data).unwrap();
            let zipped = to.finish().unwrap();
            let read = |data: &[u8]| read(encoding(OuterCipher::ChaCha20, true), data);
            assert_eq!(*read(&zipped).unwrap().xml, b"<xml/>", "{parts}");

            // With a CRC of the header after it.
            let end = zipped.len() - gzip_body(&zipped);
            let mut header = zipped[..end].to_vec();
            header[3] |= 2;
            let crc = crc32fast::hash(&header) as u16;
            let with = |crc: u16| [&header[..], &crc.to_le_bytes(), &zipped[end..]].concat();
            assert_eq!(*read(&with(crc)).unwrap().xml, b"<xml/>", "{parts}");
            assert!(matches!(read(&with(!crc)), Err(Error::Gzip)), "{parts}");
        }
    }

    /// The length of a gzip stream without its header.
    fn gzip_body(zipped: &[u8]) -> usize {
        let mut rest = zipped;
        flate2::bufread::GzDecoder::new(&mut rest).header().unwrap();
        rest.len()
    }

    #[test]
    #[cfg(not(miri))]
    fn broken_compressed_data_is_an_error() {
        let read = |data: &[u8]| read(encoding(OuterCipher::Aes256, true), data);
        let zipped = gzip(&sample(&text(300)));
        for at in 0..zipped.len() {
            let mut changed = zipped.clone();
            changed[at] ^= 0x20;
            let result = read(&changed);
            // The time and the system in its header do not matter.
            assert_eq!(result.is_ok(), (4..10).contains(&at), "{at}");
            assert!(read(&zipped[..at]).is_err(), "{at}");
        }
        // Nothing after its end counts.
        assert_eq!(*read(&[&zipped, &b"more"[..]].concat()).unwrap().xml, text(300));
    }

    #[test]
    #[cfg(not(miri))]
    fn a_broken_end_is_an_error() {
        let keys = FileKeys::new(SEED, TRANSFORMED).unwrap();
        for cipher in [OuterCipher::Aes256, OuterCipher::Twofish] {
            for compress in [false, true] {
                let encoding = encoding(cipher, compress);
                let data = sample(&text(PIECE));
                let data = if compress { gzip(&data) } else { data };
                let whole = encrypt(encoding, &data);
                let read = |data: &[u8]| keys.read_payload(encoding, data, YES);
                read(&whole).unwrap();
                assert!(matches!(read(&[]), Err(Error::Padding)));
                assert!(matches!(read(&whole[..whole.len() - 1]), Err(Error::Padding)));
                // The end is at random after this. No number from 1 to 16 is
                // likely, though it can be.
                let mut changed = whole.clone();
                *changed.last_mut().unwrap() ^= 1;
                assert!(read(&changed).is_err(), "{cipher:?} {compress}");
            }
        }
        let short = Encoding {
            iv: b"short",
            ..encoding(OuterCipher::Aes256, false)
        };
        assert!(matches!(keys.read_payload(short, &[0; 16], YES), Err(Error::Iv)));
    }

    #[test]
    fn padding_is_1_to_16_equal_bytes() {
        let with = |end: &[u8]| {
            let mut last = [&[9; 16][..], &[0; 16]].concat();
            let len = last.len();
            last[len - end.len()..].copy_from_slice(end);
            last
        };
        assert_eq!(unpadded_len(&with(&[1])), Some(31));
        assert_eq!(unpadded_len(&with(&[3, 3, 3])), Some(29));
        assert_eq!(unpadded_len(&[16; 16]), Some(0));
        for end in [&[0][..], &[2], &[1, 3, 3], &[17; 17]] {
            assert_eq!(unpadded_len(&with(end)), None, "{end:?}");
        }
        assert_eq!(unpadded_len(&[]), None);
        assert_eq!(unpadded_len(&[5]), None);
    }

    #[test]
    #[cfg(not(miri))]
    fn reading_can_be_stopped_at_each_step() {
        // A field that is skipped, an attachment, and XML.
        let data = [
            field(1, &3u32.to_le_bytes()),
            field(2, &vec![b'k'; 5 * STEP]),
            field(3, &[&[1][..], &text(5 * STEP)].concat()),
            field(0, b""),
            text(5 * STEP),
        ]
        .concat();
        let keys = FileKeys::new(SEED, TRANSFORMED).unwrap();
        for compress in [false, true] {
            let data = if compress { gzip(&data) } else { data.clone() };
            let encoding = encoding(OuterCipher::Aes256, compress);
            let data = encrypt(encoding, &data);
            let asked = Cell::new(0);
            let stop_at = |at| {
                asked.set(0);
                let go_on = || {
                    asked.set(asked.get() + 1);
                    asked.get() < at
                };
                keys.read_payload(encoding, &data, &go_on)
            };
            stop_at(usize::MAX).unwrap();
            let times = asked.get();
            assert!((15..40).contains(&times), "{times}");
            for at in [1, 2, times / 3, times / 2, times - 1, times] {
                assert!(matches!(stop_at(at), Err(Error::Cancelled)), "{at}");
                assert_eq!(asked.get(), at);
            }
        }
    }

    #[test]
    fn nothing_is_left_where_bytes_were() {
        let mut bytes = Vec::with_capacity(4);
        bytes.extend(b"abcd");
        grow(&mut bytes, 6);
        assert_eq!(bytes, b"abcd\0\0");
        assert!(bytes.capacity() >= 8);
        let at = bytes.as_ptr();
        grow(&mut bytes, 8);
        assert_eq!((bytes.len(), bytes.as_ptr()), (8, at));
    }
}
