//! Values encrypted in memory, and the keys that open them.

use std::sync::{Arc, Mutex, PoisonError, Weak};

use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use sha2::{Digest, Sha256, Sha512};
use shrouded::{Expose, ExposeMut, ShroudedArray, ShroudedBytes, ShroudedString};
use zeroize::Zeroize;

use crate::backend::run_and_wipe;
use crate::{secret_memory, Error, Failed};

/// How much of a value is on the stack at once.
const PIECE: usize = 1024;

/// The cipher of a KDBX file's inner stream.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cipher {
    ChaCha20,
    Salsa20,
}

impl Cipher {
    /// The length of a new inner stream key, as KeePass makes them.
    fn key_len(self) -> usize {
        match self {
            Cipher::ChaCha20 => 64,
            Cipher::Salsa20 => 32,
        }
    }
}

/// The nonce KDBX uses with Salsa20.
const SALSA20_NONCE: [u8; 8] = [0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A];

/// Where a value's key stream starts.
#[derive(Clone, Copy, PartialEq)]
enum Place {
    /// So many bytes into the one key stream of a file.
    InFile(u64),
    /// At the start of a key stream of its own, which has this number.
    Alone(u64),
}

/// A key in locked memory that opens values.
pub struct StreamKey {
    /// The key and, for a file with ChaCha20, the nonce after it.
    secret: ShroudedArray<44>,
    cipher: Cipher,
}

impl StreamKey {
    /// The key of a KDBX file's inner stream, from the bytes in its inner
    /// header. Those are secret: pass them from locked memory.
    pub fn new(cipher: Cipher, inner_key: &[u8]) -> Result<Self, Error> {
        Self::filled(cipher, |to| {
            match cipher {
                Cipher::ChaCha20 => copy(to, &Sha512::digest(inner_key)),
                Cipher::Salsa20 => copy(to, &Sha256::digest(inner_key)),
            }
            Ok(())
        })
    }

    /// The key that `fill` writes. That runs in [`run_and_wipe`].
    pub(crate) fn filled(
        cipher: Cipher,
        fill: impl FnOnce(&mut [u8]) -> Result<(), Failed>,
    ) -> Result<Self, Error> {
        let mut secret = secret_memory(ShroudedArray::<44>::new_with_policy)?;
        let to = secret.expose_mut();
        run_and_wipe(|| fill(to))?;
        Ok(Self { secret, cipher })
    }

    /// The key for values that come from no file.
    fn random() -> Result<Self, Error> {
        Self::filled(Cipher::ChaCha20, |to| {
            fill_random(b"sealed-values: key of new values", to)
        })
    }

    /// Which cipher the key is for.
    pub fn cipher(&self) -> Cipher {
        self.cipher
    }

    /// The key that new values are under, for a test to search for.
    #[cfg(all(test, not(miri), any(target_os = "linux", target_os = "macos", windows)))]
    pub(crate) fn of_new_values() -> Result<Arc<Self>, Error> {
        memory_key()
    }

    #[cfg(all(test, not(miri), any(target_os = "linux", target_os = "macos", windows)))]
    pub(crate) fn secret(&self) -> &[u8] {
        self.secret.expose()
    }

    /// Encrypts or decrypts `piece`, which starts `skip` bytes into the
    /// value at `place`. Its locals hold the key: call it in
    /// [`run_and_wipe`] only.
    #[inline(never)]
    fn apply(&self, place: Place, skip: usize, piece: &mut [u8]) -> Result<(), Failed> {
        let (key, nonce) = self.secret.expose().split_at(32);
        let skip = u64::try_from(skip).map_err(|_| Failed::StreamEnd)?;
        let (start, number) = match place {
            Place::InFile(at) => (at, None),
            Place::Alone(number) => (0, Some(number)),
        };
        let start = start.checked_add(skip).ok_or(Failed::StreamEnd)?;
        let end = |_| Failed::StreamEnd;
        match self.cipher {
            Cipher::ChaCha20 => {
                let mut own = [0u8; 12];
                let nonce = match number {
                    Some(number) => {
                        copy(&mut own, &number.to_le_bytes());
                        &own
                    }
                    None => nonce,
                };
                let mut cipher =
                    chacha20::ChaCha20::new_from_slices(key, nonce).map_err(|_| Failed::StreamEnd)?;
                cipher.try_seek(start).map_err(end)?;
                cipher.try_apply_keystream(piece).map_err(end)
            }
            Cipher::Salsa20 => {
                let mut cipher =
                    salsa20::Salsa20::new_from_slices(key, &SALSA20_NONCE).map_err(|_| Failed::StreamEnd)?;
                cipher.try_seek(start).map_err(end)?;
                cipher.try_apply_keystream(piece).map_err(end)
            }
        }
    }
}

impl std::fmt::Debug for StreamKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "StreamKey({:?}, [REDACTED])", self.cipher)
    }
}

/// Copies as much of `from` as `to` has room for.
pub(crate) fn copy(to: &mut [u8], from: &[u8]) {
    to.iter_mut().zip(from).for_each(|(to, from)| *to = *from);
}

/// The random bytes that a new key is made from. That is also the most a key
/// can have.
const RANDOM_INPUT: usize = 64;

/// Fills `to` with a new key. Call it in [`run_and_wipe`] only. `use_of_it`
/// differs for each kind of key.
///
/// The key is a hash of random bytes, not the bytes. The system's generator
/// may keep a block of what it gave, in ordinary memory: Windows keeps the
/// last 16 bytes. Then the other 48 are still unknown. That is 384 bits,
/// more than the 256 of any cipher here, and a hash of them says nothing about
/// itself to someone who has the block.
pub(crate) fn fill_random(use_of_it: &[u8], to: &mut [u8]) -> Result<(), Failed> {
    let mut input = [0u8; RANDOM_INPUT];
    if to.len() > input.len() {
        return Err(Failed::Random);
    }
    let filled = getrandom::fill(&mut input).map_err(|_| Failed::Random);
    #[cfg(test)]
    tests::keep_input(&input);
    if filled.is_ok() {
        // The input has one length, so the two parts cannot be mixed up.
        copy(
            to,
            &Sha512::new()
                .chain_update(use_of_it)
                .chain_update(input)
                .finalize(),
        );
    }
    input.zeroize();
    filled
}

/// The key for values that come from no file, while any of them lives. The
/// last one takes the key with it.
static MEMORY_KEY: Mutex<Weak<StreamKey>> = Mutex::new(Weak::new());

fn memory_key() -> Result<Arc<StreamKey>, Error> {
    let mut held = MEMORY_KEY.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(key) = held.upgrade() {
        return Ok(key);
    }
    let key = Arc::new(StreamKey::random()?);
    *held = Arc::downgrade(&key);
    Ok(key)
}

/// Numbers that are each given out once, by any thread. A number is the
/// nonce of one value, so none may ever come twice, not even under another
/// key.
///
/// Not an atomic number, as some 32-bit processors have none this long.
struct Numbers(Mutex<u64>);

static NUMBERS: Numbers = Numbers(Mutex::new(0));

impl Numbers {
    /// The next number, or an error for ever after the last one.
    fn next(&self) -> Result<u64, Error> {
        let mut next = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let number = *next;
        *next = number.checked_add(1).ok_or(Error::NumbersUsedUp)?;
        Ok(number)
    }
}

/// A place that no value was encrypted at yet, under the key for values that
/// come from no file. It is for one value.
pub(crate) struct Fresh {
    key: Arc<StreamKey>,
    place: Place,
}

impl Fresh {
    pub(crate) fn new() -> Result<Self, Error> {
        Ok(Self {
            key: memory_key()?,
            place: Place::Alone(NUMBERS.next()?),
        })
    }

    /// Encrypts `piece`, which starts `skip` bytes into the value. Call it in
    /// [`run_and_wipe`] only, and once for each part of the value.
    pub(crate) fn apply(&self, skip: usize, piece: &mut [u8]) -> Result<(), Failed> {
        self.key.apply(self.place, skip, piece)
    }

    /// The value, when all of it is encrypted.
    pub(crate) fn value(self, bytes: Vec<u8>) -> SealedValue {
        SealedValue {
            key: self.key,
            place: self.place,
            bytes: bytes.into(),
        }
    }
}

/// A secret kept encrypted.
///
/// A clone shares the key and copies the ciphertext. There is no `==`, as
/// it could not report an error: use [`is_same`](Self::is_same).
#[derive(Clone)]
pub struct SealedValue {
    key: Arc<StreamKey>,
    place: Place,
    bytes: Box<[u8]>,
}

impl SealedValue {
    /// Encrypts `plain`, which the caller still has to wipe.
    pub fn seal(plain: &[u8]) -> Result<Self, Error> {
        let fresh = Fresh::new()?;
        let bytes = rewrite(plain, |skip, piece| fresh.apply(skip, piece))?;
        Ok(fresh.value(bytes))
    }

    /// A value as a KDBX file stores it: `bytes` of ciphertext, which start
    /// `at` bytes into the file's key stream.
    pub fn from_file(key: &Arc<StreamKey>, at: u64, bytes: Vec<u8>) -> Self {
        Self {
            key: Arc::clone(key),
            place: Place::InFile(at),
            bytes: bytes.into(),
        }
    }

    /// The length of the plaintext, which is no secret here.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The plaintext, in locked memory of its own.
    pub fn reveal(&self) -> Result<ShroudedBytes, Error> {
        let mut plain = secret_memory(|policy| {
            ShroudedBytes::new_with_policy(self.len(), policy, |to| copy(to, &self.bytes))
        })?;
        let to = plain.expose_mut();
        run_and_wipe(|| self.key.apply(self.place, 0, to))?;
        Ok(plain)
    }

    /// The plaintext as text, in locked memory of its own.
    pub fn reveal_text(&self) -> Result<ShroudedString, Error> {
        let mut plain =
            secret_memory(|policy| ShroudedString::new_with_policy("\0".repeat(self.len()), policy))?;
        // SAFETY: the bytes are zeros or whole UTF-8 again before the borrow
        // ends. `apply` and `from_utf8` return errors and do not panic, and
        // after a panic `plain` is only wiped.
        let to = unsafe { plain.expose_mut().as_bytes_mut() };
        copy(to, &self.bytes);
        run_and_wipe(|| {
            let opened = self.key.apply(self.place, 0, to);
            let result = opened.and_then(|()| std::str::from_utf8(to).map(drop).map_err(|_| Failed::NotText));
            if result.is_err() {
                to.zeroize();
            }
            result
        })?;
        Ok(plain)
    }

    /// The plaintext as text, with the replacement character in place of
    /// what is not UTF-8, as in [`String::from_utf8_lossy`]. It is in locked
    /// memory of its own.
    pub fn reveal_text_lossy(&self) -> Result<ShroudedString, Error> {
        match self.reveal_text() {
            Err(Error::NotText) => {}
            text => return text,
        }
        let bytes = self.reveal()?;
        let bytes = bytes.expose();
        let mut len = 0usize;
        run_and_wipe(|| {
            for piece in lossy(bytes) {
                len = len.saturating_add(piece.len());
            }
            Ok(())
        })?;
        let mut text = secret_memory(|policy| ShroudedString::new_with_policy("\0".repeat(len), policy))?;
        // SAFETY: only whole pieces of UTF-8 are written, one after the
        // other, and the zeros after them are UTF-8 too. An error leaves them
        // as they were.
        let mut to = unsafe { text.expose_mut().as_bytes_mut() };
        run_and_wipe(|| {
            for piece in lossy(bytes) {
                let (part, rest) = to.split_at_mut_checked(piece.len()).ok_or(Failed::NotText)?;
                copy(part, piece.as_bytes());
                to = rest;
            }
            Ok(())
        })?;
        Ok(text)
    }

    /// Whether two values have the same plaintext. The time depends on
    /// their lengths, and on whether one is a clone of the other.
    pub fn is_same(&self, other: &Self) -> Result<bool, Error> {
        if self.len() != other.len() {
            return Ok(false);
        }
        // A clone needs no locked memory, so a value is always the same as
        // itself.
        if Arc::ptr_eq(&self.key, &other.key) && self.place == other.place && self.bytes == other.bytes {
            return Ok(true);
        }
        let mut same = false;
        run_and_wipe(|| {
            let mut differs = 0;
            for (mine, theirs) in self.pieces().zip(other.pieces()) {
                let (mut a, mut b) = ([0; PIECE], [0; PIECE]);
                let (a, b) = (self.open(mine, &mut a)?, other.open(theirs, &mut b)?);
                differs = a.iter().zip(&*b).fold(differs, |d, (a, b)| d | (a ^ b));
            }
            same = std::hint::black_box(differs) == 0;
            Ok(())
        })?;
        Ok(same)
    }

    /// The SHA-256 of `prefix` and then the plaintext, to see later whether
    /// it changed. `prefix` is no secret.
    ///
    /// The hash is in ordinary memory. Someone who gets it can test guesses
    /// against it, so it hides a random password and not a poor one.
    pub fn sha256(&self, prefix: &[u8]) -> Result<[u8; 32], Error> {
        let mut out = [0; 32];
        run_and_wipe(|| {
            let mut hash = Sha256::new();
            hash.update(prefix);
            for piece in self.pieces() {
                hash.update(self.open(piece, &mut [0; PIECE])?);
            }
            copy(&mut out, &hash.finalize());
            Ok(())
        })?;
        Ok(out)
    }

    /// The ciphertext in pieces, each with where it starts.
    fn pieces(&self) -> impl Iterator<Item = (usize, &[u8])> {
        (0..).step_by(PIECE).zip(self.bytes.chunks(PIECE))
    }

    /// Decrypts what starts `skip` bytes into the value, as much as `to` has
    /// room for. Call it in [`run_and_wipe`] only.
    pub(crate) fn open_into(&self, skip: usize, to: &mut [u8]) -> Result<(), Failed> {
        copy(to, self.bytes.split_at_checked(skip).ok_or(Failed::StreamEnd)?.1);
        self.key.apply(self.place, skip, to)
    }

    /// Decrypts one of the [`pieces`](Self::pieces) into `to`. Call it in
    /// [`run_and_wipe`] only.
    fn open<'a>(&self, (skip, piece): (usize, &[u8]), to: &'a mut [u8; PIECE]) -> Result<&'a mut [u8], Failed> {
        let to = to.split_at_mut_checked(piece.len()).ok_or(Failed::StreamEnd)?.0;
        copy(to, piece);
        self.key.apply(self.place, skip, to)?;
        Ok(to)
    }
}

impl std::fmt::Debug for SealedValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// The parts of `bytes` that are UTF-8, and a replacement character for each
/// of the others.
fn lossy(bytes: &[u8]) -> impl Iterator<Item = &str> {
    bytes.utf8_chunks().flat_map(|chunk| {
        let invalid = !chunk.invalid().is_empty();
        [chunk.valid(), if invalid { "\u{fffd}" } else { "" }]
    })
}

/// Passes `from` through `change` in [`run_and_wipe`], a piece at a time, and
/// returns what comes out in ordinary memory. So that must be ciphertext.
fn rewrite(from: &[u8], change: impl Fn(usize, &mut [u8]) -> Result<(), Failed>) -> Result<Vec<u8>, Error> {
    let mut out = vec![0; from.len()];
    run_and_wipe(|| {
        let mut buffer = [0; PIECE];
        for ((skip, from), to) in (0..)
            .step_by(PIECE)
            .zip(from.chunks(PIECE))
            .zip(out.chunks_mut(PIECE))
        {
            let Some((piece, _)) = buffer.split_at_mut_checked(from.len()) else {
                return Err(Failed::StreamEnd);
            };
            copy(piece, from);
            change(skip, piece)?;
            copy(to, piece);
        }
        Ok(())
    })?;
    Ok(out)
}

/// The key stream of a KDBX file that is being written.
///
/// It makes the key itself and moves on with each value, so no part of the
/// stream can be used for two values, or in two files.
#[derive(Debug)]
pub struct StreamWriter {
    inner_key: ShroudedBytes,
    key: StreamKey,
    at: u64,
}

impl StreamWriter {
    /// Starts a key stream under a new random key.
    pub fn new(cipher: Cipher) -> Result<Self, Error> {
        let mut inner_key =
            secret_memory(|policy| ShroudedBytes::new_with_policy(cipher.key_len(), policy, |_| {}))?;
        let to = inner_key.expose_mut();
        run_and_wipe(|| fill_random(b"sealed-values: inner key of a file", to))?;
        let key = StreamKey::new(cipher, inner_key.expose())?;
        Ok(Self {
            inner_key,
            key,
            at: 0,
        })
    }

    pub(crate) fn cipher(&self) -> Cipher {
        self.key.cipher
    }

    /// The key as the file's inner header stores it. The inner header is
    /// secret, so it must not go through ordinary memory.
    pub fn inner_key(&self) -> &ShroudedBytes {
        &self.inner_key
    }

    /// The ciphertext of `value` for the next place in the stream, which is
    /// also its place in the file: values must be written in this order.
    ///
    /// After an error the place is not used again.
    pub fn append(&mut self, value: &SealedValue) -> Result<Vec<u8>, Error> {
        let at = self.at;
        let len = u64::try_from(value.len()).map_err(|_| Error::StreamEnd)?;
        self.at = at.checked_add(len).ok_or(Error::StreamEnd)?;
        rewrite(&value.bytes, |skip, piece| {
            value.key.apply(value.place, skip, piece)?;
            self.key.apply(Place::InFile(at), skip, piece)
        })
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
pub(crate) mod tests {
    use super::*;
    use std::cell::RefCell;
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    const CIPHERS: [Cipher; 2] = [Cipher::ChaCha20, Cipher::Salsa20];

    /// As long as a file's key stream, made the plain way.
    fn stream(cipher: Cipher, inner_key: &[u8], len: usize) -> Vec<u8> {
        let mut out = vec![0; len];
        match cipher {
            Cipher::ChaCha20 => {
                let hash = Sha512::digest(inner_key);
                chacha20::ChaCha20::new_from_slices(&hash[..32], &hash[32..44])
                    .unwrap()
                    .apply_keystream(&mut out)
            }
            Cipher::Salsa20 => salsa20::Salsa20::new_from_slices(&Sha256::digest(inner_key), &SALSA20_NONCE)
                .unwrap()
                .apply_keystream(&mut out),
        }
        out
    }

    fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
        a.iter().zip(b).map(|(a, b)| a ^ b).collect()
    }

    fn sample(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 7 % 251) as u8).collect()
    }

    /// Miri is slow, so it gets a few.
    const LENGTHS: &[usize] = if cfg!(miri) {
        &[0, 65, PIECE + 1]
    } else {
        &[0, 1, 63, 64, 65, PIECE - 1, PIECE, PIECE + 1, 3 * PIECE + 7]
    };

    thread_local! {
        /// The random bytes this thread's keys were made from, if a test
        /// asks for them.
        pub(crate) static INPUTS: RefCell<Option<Vec<ShroudedBytes>>> = const { RefCell::new(None) };
    }

    pub(super) fn keep_input(input: &[u8]) {
        INPUTS.with_borrow_mut(|inputs| {
            if let Some(inputs) = inputs {
                let copied =
                    ShroudedBytes::new_with_policy(input.len(), crate::backend::MEMORY, |to| copy(to, input));
                inputs.push(copied.unwrap());
            }
        });
    }

    #[test]
    fn each_target_has_the_protection_that_the_docs_say() {
        let locked = !cfg!(target_arch = "wasm32");
        assert_eq!(crate::PROTECTION.is_locked(), locked);
    }

    #[test]
    fn a_new_key_is_a_hash_of_random_bytes() {
        INPUTS.set(Some(Vec::new()));
        let key = StreamKey::random().unwrap();
        // The lengths that KeePass writes.
        let chacha = StreamWriter::new(Cipher::ChaCha20).unwrap();
        let salsa = StreamWriter::new(Cipher::Salsa20).unwrap();
        assert_eq!(chacha.inner_key().expose().len(), 64);
        assert_eq!(salsa.inner_key().expose().len(), 32);

        let inputs = INPUTS.take().unwrap();
        let made: [(&[u8], &str); 3] = [
            (key.secret.expose(), "sealed-values: key of new values"),
            (chacha.inner_key().expose(), "sealed-values: inner key of a file"),
            (salsa.inner_key().expose(), "sealed-values: inner key of a file"),
        ];
        assert_eq!(inputs.len(), made.len());
        for (input, (key, use_of_it)) in inputs.iter().zip(made) {
            assert_eq!(input.expose().len(), 64);
            let hash = Sha512::digest([use_of_it.as_bytes(), input.expose()].concat());
            assert_eq!(key, &hash[..key.len()]);
        }
        assert_ne!(inputs[0].expose(), inputs[1].expose());
        assert_ne!(inputs[1].expose(), inputs[2].expose());
    }

    #[test]
    fn a_key_is_never_longer_than_its_input() {
        let mut to = [0u8; RANDOM_INPUT + 1];
        assert!(fill_random(b"", &mut to).is_err());
        assert_eq!(to, [0; RANDOM_INPUT + 1]);
    }

    #[test]
    fn a_sealed_value_opens_at_every_length() {
        for &len in LENGTHS {
            let plain = sample(len);
            let sealed = SealedValue::seal(&plain).unwrap();
            assert_eq!(sealed.len(), len);
            assert!(len < 8 || sealed.bytes[..] != plain[..]);
            assert_eq!(sealed.reveal().unwrap().expose(), plain);
            let mut prefixed = b"title".to_vec();
            prefixed.extend(&plain);
            assert_eq!(
                sealed.sha256(b"title").unwrap()[..],
                Sha256::digest(&prefixed)[..]
            );
        }
    }

    #[test]
    fn a_file_is_read_and_written_as_one_stream() {
        for (from, to) in CIPHERS.into_iter().zip(CIPHERS.into_iter().rev()) {
            let total = LENGTHS.iter().sum();
            let read = stream(from, b"an inner key", total);
            let key = Arc::new(StreamKey::new(from, b"an inner key").unwrap());
            let mut writer = StreamWriter::new(to).unwrap();
            assert_eq!(writer.inner_key().len(), to.key_len());
            let written = stream(to, writer.inner_key().expose(), total);
            let mut at = 0;
            for &len in LENGTHS {
                let plain = sample(len);
                let value = SealedValue::from_file(&key, at as u64, xor(&plain, &read[at..]));
                assert_eq!(value.reveal().unwrap().expose(), plain);
                assert_eq!(writer.append(&value).unwrap(), xor(&plain, &written[at..]));
                at += len;
            }
        }
    }

    #[test]
    fn values_compare_by_plaintext() {
        for &len in LENGTHS {
            let mut plain = sample(len);
            let (a, b) = (
                SealedValue::seal(&plain).unwrap(),
                SealedValue::seal(&plain).unwrap(),
            );
            assert!(a.is_same(&b).unwrap() && a.is_same(&a.clone()).unwrap());
            assert!(len < 8 || a.bytes != b.bytes);
            if let Some(last) = plain.last_mut() {
                *last ^= 1;
                assert!(!a.is_same(&SealedValue::seal(&plain).unwrap()).unwrap());
            }
            plain.push(0);
            assert!(!a.is_same(&SealedValue::seal(&plain).unwrap()).unwrap());
        }
    }

    #[test]
    fn text_has_to_be_text() {
        let text = SealedValue::seal("pässword".as_bytes()).unwrap();
        assert_eq!(text.reveal_text().unwrap().expose(), "pässword");
        let other = SealedValue::seal(&[b'a', 0xff]).unwrap();
        assert!(matches!(other.reveal_text(), Err(Error::NotText)));
        assert_eq!(other.reveal().unwrap().expose(), [b'a', 0xff]);
        for bytes in [
            &b"text"[..],
            b"",
            b"\xff",
            b"a\xffb",
            b"\xff\xfe\xfd",
            b"ok \xe2\x82",
            b"\xf0\x9f\x98\x80\xc3",
            &b"\xc3".repeat(PIECE + 1),
        ] {
            let value = SealedValue::seal(bytes).unwrap();
            assert_eq!(
                value.reveal_text_lossy().unwrap().expose(),
                String::from_utf8_lossy(bytes),
                "{bytes:?}"
            );
        }
    }

    #[test]
    fn nothing_prints_a_secret() {
        let value = SealedValue::seal(b"hunter2").unwrap();
        let writer = StreamWriter::new(Cipher::ChaCha20).unwrap();
        let printed = format!("{value:?} {:?} {writer:?}", value.key);
        assert_eq!(printed.matches("[REDACTED]").count(), 4, "{printed}");
        assert!(!printed.contains("hunter2"));
    }

    #[test]
    #[cfg(not(target_arch = "wasm32"))] // It has no threads.
    fn no_two_values_share_a_key_stream() {
        // The ciphertext of zeros is the key stream itself.
        let blocks = Mutex::new(std::collections::HashSet::new());
        let (threads, each) = if cfg!(miri) { (3, 3) } else { (16, 500) };
        std::thread::scope(|s| {
            for _ in 0..threads {
                s.spawn(|| {
                    for _ in 0..each {
                        let value = SealedValue::seal(&[0; 128]).unwrap();
                        for block in value.bytes.chunks(64) {
                            assert!(blocks.lock().unwrap().insert(block.to_vec()), "used twice");
                        }
                    }
                });
            }
        });
        assert_eq!(blocks.into_inner().unwrap().len(), threads * each * 2);
    }

    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn numbers_end_and_do_not_start_again() {
        let numbers = Numbers(Mutex::new(u64::MAX - 3));
        let given = Mutex::new(Vec::new());
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    for _ in 0..5 {
                        match numbers.next() {
                            Ok(n) => given.lock().unwrap().push(n),
                            Err(e) => assert!(matches!(e, Error::NumbersUsedUp)),
                        }
                    }
                });
            }
        });
        let mut given = given.into_inner().unwrap();
        given.sort();
        assert_eq!(given, [u64::MAX - 3, u64::MAX - 2, u64::MAX - 1]);
        assert!(numbers.next().is_err());
    }

    #[test]
    fn a_key_stream_ends_with_an_error() {
        /// What ChaCha20 has for one key and nonce: 2^32 blocks.
        const END: u64 = 64 << 32;
        let key = Arc::new(StreamKey::new(Cipher::ChaCha20, b"key").unwrap());
        let at = |at, len| SealedValue::from_file(&key, at, vec![0; len]).reveal();
        assert!(at(END - 128, 64).is_ok());
        for (start, len) in [(END - 64, 65), (END, 1), (u64::MAX, 2)] {
            assert!(matches!(at(start, len), Err(Error::StreamEnd)), "{start} {len}");
        }
        for cipher in CIPHERS {
            let mut writer = StreamWriter::new(cipher).unwrap();
            writer.at = u64::MAX - 1;
            let value = SealedValue::seal(&[1; 2]).unwrap();
            assert!(matches!(writer.append(&value), Err(Error::StreamEnd)));
            assert_eq!(writer.at, u64::MAX - 1);
        }
    }

    #[test]
    fn a_place_is_not_used_again_after_an_error() {
        let mut writer = StreamWriter::new(Cipher::ChaCha20).unwrap();
        let key = Arc::new(StreamKey::new(Cipher::ChaCha20, b"key").unwrap());
        let bad = SealedValue::from_file(&key, 64 << 32, vec![0; 5]);
        assert!(writer.append(&bad).is_err());
        let zeros = SealedValue::seal(&[0; 20]).unwrap();
        let expected = stream(Cipher::ChaCha20, writer.inner_key().expose(), 25);
        assert_eq!(writer.append(&zeros).unwrap(), expected[5..]);
    }

    #[test]
    #[cfg(not(any(miri, target_arch = "wasm32")))]
    fn no_operation_uses_a_third_of_its_stack() {
        use crate::keys::tests::{SEED, TRANSFORMED};
        use crate::{backend::DEEPEST, FileKeys, NewAttachment, PayloadWriter, SIZE};
        let mut most = 0;
        let mut measure = |name: &str, work: &mut dyn FnMut()| {
            DEEPEST.set(0);
            work();
            println!("{name:<20} {:>6} bytes of stack", DEEPEST.get());
            assert!(DEEPEST.get() > 0, "nothing was measured");
            most = most.max(DEEPEST.get());
        };
        let plain = sample(3 * PIECE + 7);
        let mut value = None;
        measure("random key", &mut || drop(StreamKey::random().unwrap()));
        measure("seal", &mut || value = Some(SealedValue::seal(&plain).unwrap()));
        let value = value.unwrap();
        measure("reveal", &mut || drop(value.reveal().unwrap()));
        let other = SealedValue::seal(&plain).unwrap();
        measure("is_same", &mut || assert!(value.is_same(&other).unwrap()));
        measure("sha256", &mut || {
            assert_ne!(value.sha256(b"prefix").unwrap(), [0; 32])
        });
        let text = SealedValue::seal("text €".repeat(500).as_bytes()).unwrap();
        measure("reveal_text", &mut || drop(text.reveal_text().unwrap()));
        let text = SealedValue::seal(&b"text \xff".repeat(500)).unwrap();
        measure("reveal_text_lossy", &mut || {
            drop(text.reveal_text_lossy().unwrap())
        });
        for cipher in CIPHERS {
            measure("file key", &mut || drop(StreamKey::new(cipher, &plain).unwrap()));
            let key = Arc::new(StreamKey::new(cipher, b"key").unwrap());
            let read = SealedValue::from_file(&key, 77, plain.clone());
            measure("reveal from file", &mut || drop(read.reveal().unwrap()));
            let mut writer = StreamWriter::new(cipher).unwrap();
            measure("append", &mut || drop(writer.append(&read).unwrap()));
        }
        let mut keys = None;
        measure("keys of a file", &mut || {
            keys = Some(FileKeys::new(SEED, TRANSFORMED).unwrap())
        });
        let keys = keys.unwrap();
        measure("check_header", &mut || {
            assert!(!keys.check_header(&plain, &[0; 32]).unwrap())
        });
        measure("read_blocks", &mut || {
            let block = [&[0; 32][..], &[5, 0, 0, 0], b"block"].concat();
            let result = keys.read_blocks(&block, &|| true);
            assert!(matches!(result, Err(Error::BlockMac(0))))
        });
        for cipher in crate::read::tests::CIPHERS {
            for gzip in [false, true] {
                let (encoding, data) = crate::read::tests::sample_file(cipher, gzip);
                measure(&format!("read {cipher:?} {gzip}"), &mut || {
                    drop(keys.read_payload(encoding, &data, &|| true).unwrap())
                });
            }
        }
        let sealed = SealedValue::seal(&plain).unwrap();
        for cipher in crate::read::tests::CIPHERS {
            for gzip in [false, true] {
                measure(&format!("write {cipher:?} {gzip}"), &mut || {
                    let writer = PayloadWriter::new(TRANSFORMED, cipher, Some(Cipher::ChaCha20)).unwrap();
                    writer.header_mac(b"header").unwrap();
                    let secret = NewAttachment::Sealed(&sealed);
                    writer.write(gzip, &[secret], &plain).unwrap();
                });
            }
        }
        println!("the most is {most} of {SIZE}");
        // A processor with wider instructions can fail this, as the ciphers
        // then do more blocks at a time. What must hold is that all of it fits
        // in `SIZE`: a guard page ends the locked stack there, and the
        // portable backend wipes no more than that. So look at what grew
        // before you raise this limit.
        assert!(most * 3 <= SIZE, "{most} of {SIZE}");
    }
}
