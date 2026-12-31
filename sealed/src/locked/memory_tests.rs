//! Looks for secrets in this process's own memory, while a call runs and
//! after it. It asks the system which memory is locked, so it checks the
//! locks too.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::HashMap;
use std::hint::black_box;
use std::io::Write;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use cbc::cipher::{block_padding::Pkcs7, BlockModeEncrypt};
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use hmac::Mac;
use sha2::{Digest, Sha512};
use shrouded::{Expose, ExposeMut, Policy, ShroudedBytes};

use super::stack::tests::{child, BEFORE_THE_END};
use super::stack::LockedStack;
use crate::value::fill_random;
use crate::value::tests::INPUTS;
use crate::{Attachment, Encoding, FileKeys, OuterCipher};
use crate::{Cipher, SealedValue, StreamKey, StreamWriter};

/// Bytes at the start and end of a buffer that the next one has again, so
/// that a piece across the edge is found.
const OVERLAP: usize = PIECE - 1;
/// As many bytes as are unused after a flag in a type of 8-byte parts. Such
/// bytes are copied with the rest, so they can hold a piece of a secret on
/// its own.
const PIECE: usize = 7;

/// Short pieces of secrets, and what each is a piece of. They are kept
/// masked: the list itself must not be what a scan finds.
#[derive(Default)]
struct Pieces {
    masked: HashMap<u64, &'static str>,
    /// Whether any piece has this first byte pair.
    first: Vec<bool>,
}

/// As long as the scan's buffer.
static ZEROS: [u8; 64 << 10] = [0; 64 << 10];

const MASK: u64 = 0x9e37_79b9_7f4a_7c15;

/// A piece as one number, masked.
fn masked(piece: &[u8]) -> u64 {
    let mut bytes = [0; 8];
    bytes[..PIECE].copy_from_slice(piece);
    u64::from_ne_bytes(bytes) ^ MASK
}

impl Pieces {
    /// Call it on a locked stack, as `secret` passes through its locals.
    fn add(&mut self, secret: &[u8], what: &'static str) {
        self.first.resize(1 << 16, false);
        for piece in secret.windows(PIECE) {
            self.first[usize::from(u16::from_ne_bytes([piece[0], piece[1]]))] = true;
            self.masked.insert(masked(piece), what);
        }
    }

    fn look(&self, memory: &[u8], found: &mut Vec<&'static str>) {
        // Much of what a system reserves was never used.
        if memory == &ZEROS[..memory.len()] {
            return;
        }
        for piece in memory.windows(PIECE) {
            if self.first[usize::from(u16::from_ne_bytes([piece[0], piece[1]]))] {
                found.extend(self.masked.get(&masked(piece)));
            }
        }
    }
}

/// What of the secrets is in memory, without repeats.
#[derive(Debug, PartialEq, Clone, Default)]
struct Found {
    ordinary: Vec<&'static str>,
    locked: Vec<&'static str>,
}

/// Everything a scan needs, on a thread of its own, so that a call can ask
/// for one from the middle of its work.
struct Scanner(Arc<Shared>);

struct Shared {
    pieces: Mutex<Pieces>,
    turn: Mutex<Turn>,
    changed: Condvar,
}

#[derive(Default)]
struct Turn {
    /// A scan is to be made, or is not done yet.
    asked: bool,
    /// What each scan found that nobody took yet.
    found: Vec<Found>,
    /// No more scans: nobody asks for one, or one failed.
    ended: bool,
}

impl Shared {
    /// Also after a panic, which leaves the flags right. This runs in a
    /// destructor, where another panic would hide the first.
    fn turn(&self) -> MutexGuard<'_, Turn> {
        self.turn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Has a scan made, and waits for it.
    ///
    /// A call asks from the locked stack. So this only changes flags: what is
    /// put on the heap from there has unused bytes, with whatever secret was
    /// on that stack.
    fn ask(&self) {
        let mut turn = self.turn();
        turn.asked = true;
        self.changed.notify_all();
        while turn.asked {
            assert!(!turn.ended, "the scan failed");
            turn = self.changed.wait(turn).unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn take(&self) -> Vec<Found> {
        std::mem::take(&mut self.turn().found)
    }

    fn end(&self) {
        self.turn().ended = true;
        self.changed.notify_all();
    }

    fn make_scans(&self) {
        // The copy it searches is a secret too, and so is what the search
        // leaves on its stack.
        let mut buffer = ShroudedBytes::new_with_policy(ZEROS.len(), Policy::Strict, |_| {}).unwrap();
        let mut stack = LockedStack::new().unwrap();
        loop {
            let mut turn = self.turn();
            while !turn.asked {
                if turn.ended {
                    return;
                }
                turn = self.changed.wait(turn).unwrap_or_else(PoisonError::into_inner);
            }
            drop(turn);
            let mut found = Found::default();
            scan(&self.pieces.lock().unwrap(), &mut buffer, &mut stack, &mut found);
            let mut turn = self.turn();
            turn.found.push(found);
            turn.asked = false;
            self.changed.notify_all();
        }
    }
}

impl Scanner {
    fn new(pieces: Pieces) -> Self {
        let shared = Arc::new(Shared {
            pieces: Mutex::new(pieces),
            turn: Mutex::default(),
            changed: Condvar::new(),
        });
        let of_thread = shared.clone();
        std::thread::spawn(move || {
            let made = catch_unwind(AssertUnwindSafe(|| of_thread.make_scans()));
            // Else the one who asked would wait for ever.
            if made.is_err() {
                of_thread.end();
            }
        });
        Self(shared)
    }

    /// Looks for one more secret from now on.
    fn add(&self, secret: &[u8], what: &'static str) {
        let mut pieces = self.0.pieces.lock().unwrap();
        let add = || {
            pieces.add(secret, what);
            Ok(())
        };
        LockedStack::new().unwrap().run(add).unwrap();
    }

    fn scan(&self) -> Found {
        self.0.ask();
        self.0.take().pop().unwrap()
    }
}

impl Drop for Scanner {
    fn drop(&mut self) {
        self.0.end();
    }
}

/// Adds what is in memory to `found`.
fn scan(pieces: &Pieces, buffer: &mut ShroudedBytes, stack: &mut LockedStack, found: &mut Found) {
    // Memory that is freed after the system listed it cannot be read. Other
    // memory can be new then, so it all starts again.
    let mut tries = 1;
    while scan_once(pieces, buffer, stack, found) > 0 {
        assert!(tries < 10, "the memory never stays as it is");
        tries += 1;
    }
}

/// Returns how many bytes were freed before they could be read.
fn scan_once(pieces: &Pieces, buffer: &mut ShroudedBytes, stack: &mut LockedStack, found: &mut Found) -> usize {
    let regions = system::regions();
    assert!(regions.iter().any(|r| r.locked), "nothing is locked");
    let buffer = buffer.expose_mut();
    let own = buffer.as_ptr() as usize;
    let (mut read, mut missed, mut freed) = (0, 0, 0);
    for region in regions {
        let to = if region.locked {
            &mut found.locked
        } else {
            &mut found.ordinary
        };
        let mut before = to.len();
        let mut at = region.start;
        // A page that cannot be read makes a longer read fail. Only that
        // page may be left out, so then it reads up to the end of one page.
        let mut one_page = false;
        while at < region.end {
            // A 32-bit program can have memory at the end of all addresses.
            let to_page_end = (at.saturating_add(OVERLAP + 1))
                .checked_next_multiple_of(4096)
                .unwrap_or(usize::MAX);
            let next = if one_page {
                to_page_end
            } else {
                at.saturating_add(buffer.len())
            }
            .min(region.end);
            let is_own = at < own + buffer.len() && own < next;
            let piece = &mut buffer[..next - at];
            if is_own {
            } else if system::read(at, piece) {
                read += piece.len();
                stack
                    .run(|| {
                        pieces.look(piece, to);
                        Ok(())
                    })
                    .unwrap();
            } else if !one_page {
                one_page = true;
                continue;
            } else if system::is_freed(at) {
                freed += next - at;
                at = next;
                continue;
            } else {
                missed += next - at;
                println!("could not read the page before {next:x}: {}", region.about);
                at = next;
                continue;
            }
            if !region.locked && to.len() > before {
                let mut what = to[before..].to_vec();
                what.dedup();
                let pieces = to.len() - before;
                println!("{pieces} pieces of {what:?} near {at:x} in {}", region.about);
                before = to.len();
            }
            one_page = false;
            at = if next < region.end { next - OVERLAP } else { next };
        }
    }
    // A little can go away in between. More is a fault in the scan.
    println!(
        "read {} kB of memory, could not read {} kB, and {} kB were freed before",
        read >> 10,
        missed >> 10,
        freed >> 10
    );
    assert!(
        missed < read / 100,
        "{missed} bytes could not be read, {read} could"
    );
    for found in [&mut found.ordinary, &mut found.locked] {
        found.sort_unstable();
        found.dedup();
    }
    freed
}

struct Region {
    start: usize,
    end: usize,
    locked: bool,
    /// What the system says of it, to explain a finding.
    about: String,
}

/// The four blocks of 16 bytes of each random input: that of the key for new
/// values, then those of eight inner keys.
const INPUT_BLOCKS: [[&str; 4]; 9] = [
    [
        "input 1, block 1",
        "input 1, block 2",
        "input 1, block 3",
        "input 1, block 4",
    ],
    [
        "input 2, block 1",
        "input 2, block 2",
        "input 2, block 3",
        "input 2, block 4",
    ],
    [
        "input 3, block 1",
        "input 3, block 2",
        "input 3, block 3",
        "input 3, block 4",
    ],
    [
        "input 4, block 1",
        "input 4, block 2",
        "input 4, block 3",
        "input 4, block 4",
    ],
    [
        "input 5, block 1",
        "input 5, block 2",
        "input 5, block 3",
        "input 5, block 4",
    ],
    [
        "input 6, block 1",
        "input 6, block 2",
        "input 6, block 3",
        "input 6, block 4",
    ],
    [
        "input 7, block 1",
        "input 7, block 2",
        "input 7, block 3",
        "input 7, block 4",
    ],
    [
        "input 8, block 1",
        "input 8, block 2",
        "input 8, block 3",
        "input 8, block 4",
    ],
    [
        "input 9, block 1",
        "input 9, block 2",
        "input 9, block 3",
        "input 9, block 4",
    ],
];

fn is_input(what: &str) -> bool {
    INPUT_BLOCKS.iter().flatten().any(|name| *name == what)
}

const VALUE: usize = 40;
/// Not at the start of a block, as few values are.
const AT: u64 = 1000;

/// A key, a value and all that comes from them, made in locked memory.
struct Secrets {
    inner: ShroudedBytes,
    plain: ShroudedBytes,
    sealed: Vec<u8>,
    scanner: Scanner,
}

fn secrets() -> Secrets {
    let new = |len| ShroudedBytes::new_with_policy(len, Policy::Strict, |_| {}).unwrap();
    let (mut inner, mut plain) = (new(64), new(VALUE));
    let mut sealed = vec![0u8; VALUE];
    let mut pieces = Pieces::default();
    LockedStack::new()
        .unwrap()
        .run(|| {
            // As the crate makes keys. The system's generator may keep a
            // part of what it gives, and that must not be a secret here.
            fill_random(b"a test's inner key", inner.expose_mut())?;
            fill_random(b"a test's plaintext", plain.expose_mut())?;
            let hash = Sha512::digest(inner.expose());
            let mut stream = [0u8; VALUE];
            let mut cipher = chacha20::ChaCha20::new_from_slices(&hash[..32], &hash[32..44]).unwrap();
            cipher.seek(AT);
            cipher.apply_keystream(&mut stream);
            for ((to, a), b) in sealed.iter_mut().zip(&stream).zip(plain.expose()) {
                *to = a ^ b;
            }
            pieces.add(inner.expose(), "inner key");
            pieces.add(&hash, "stream key");
            pieces.add(&stream, "key stream");
            pieces.add(plain.expose(), "plaintext");
            Ok(())
        })
        .unwrap();
    let scanner = Scanner::new(pieces);
    Secrets {
        inner,
        plain,
        sealed,
        scanner,
    }
}

/// Runs `call`, and returns what is in memory at the end of each piece of
/// work it does on a locked stack, then what is there after it.
fn watch<R>(secrets: &Secrets, call: impl FnOnce() -> R) -> (Vec<Found>, Found, R) {
    let shared = secrets.scanner.0.clone();
    BEFORE_THE_END.set(Some(Box::new(move || shared.ask())));
    let result = call();
    BEFORE_THE_END.set(None);
    let inside = secrets.scanner.0.take();
    (inside, secrets.scanner.scan(), result)
}

/// Checks that `call` has something secret in locked memory while it runs,
/// or the scan looked at the wrong moment, and nothing in ordinary memory
/// then or later.
fn check<R>(name: &str, secrets: &Secrets, expected: &[&str], call: impl FnOnce() -> R) -> R {
    let (inside, after, result) = watch(secrets, call);
    assert!(!inside.is_empty(), "{name}: never looked");
    let mut locked = Vec::new();
    for found in &inside {
        assert_eq!(found.ordinary, [""; 0], "{name}, while it ran");
        locked.extend(&found.locked);
    }
    for what in expected {
        assert!(locked.contains(what), "{name}: no {what} in {locked:?}");
    }
    assert_eq!(after.ordinary, [""; 0], "{name}, after it");
    println!(
        "{name:<12} looked {} times: nothing in ordinary memory",
        inside.len() + 1
    );
    result
}

/// Runs one of the scans in a process that does nothing else. Other tests
/// would change the memory while it is read.
fn alone(test: &str) {
    let out = child(&format!("backend::memory_tests::{test}"));
    println!("{}", String::from_utf8_lossy(&out.stdout));
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn no_operation_leaves_a_secret_in_ordinary_memory() {
    alone("child_checks_every_operation");
}

#[test]
fn no_file_leaves_a_secret_in_ordinary_memory() {
    alone("child_checks_a_file");
}

/// In ordinary memory, what a call has while it runs is there. After it, only
/// what the caller holds may be.
#[test]
fn work_in_ordinary_memory_is_wiped() {
    alone("child_checks_ordinary_memory");
}

/// The scan finds what is there: a copy on the heap, one in a static, and what
/// an ordinary call has on its stack while it runs.
#[test]
fn a_scan_finds_a_secret_in_ordinary_memory() {
    alone("child_finds_what_is_there");
}

#[test]
#[ignore = "a child of a test above"]
fn child_checks_every_operation() {
    let s = secrets();
    let start = s.scanner.scan();
    assert_eq!(start.ordinary, [""; 0], "before anything ran");
    assert_eq!(start.locked, ["inner key", "plaintext"]);

    let opening = ["stream key", "plaintext"];
    let key = check("file key", &s, &["inner key", "stream key"], || {
        Arc::new(StreamKey::new(Cipher::ChaCha20, s.inner.expose()).unwrap())
    });
    let value = SealedValue::from_file(&key, AT, s.sealed.clone());
    let revealed = check("reveal", &s, &opening, || value.reveal().unwrap());
    assert!(revealed.expose() == s.plain.expose());
    drop(revealed);
    check("sha256", &s, &opening, || value.sha256(b"prefix").unwrap());
    let other = SealedValue::from_file(&key, AT + 1, s.sealed.clone());
    let same = check("is_same", &s, &opening, || value.is_same(&other).unwrap());
    assert!(!same);
    let mut writer = StreamWriter::new(Cipher::ChaCha20).unwrap();
    let written = check("append", &s, &opening, || writer.append(&value).unwrap());
    assert_eq!(written.len(), VALUE);
    let new = check("seal", &s, &["plaintext"], || {
        SealedValue::seal(s.plain.expose()).unwrap()
    });
    drop(new);
    // Random bytes are seldom text, so this ends with an error, after it
    // has opened the value.
    let _ = check("reveal_text", &s, &opening, || value.reveal_text());
    let text = check("reveal_text_lossy", &s, &opening, || {
        value.reveal_text_lossy().unwrap()
    });
    drop(text);

    // The keys this crate makes itself.
    INPUTS.set(Some(Vec::new()));
    let own = StreamKey::of_new_values().unwrap();
    s.scanner.add(own.secret(), "key of new values");
    let writers: Vec<_> = (0..8)
        .map(|_| StreamWriter::new(Cipher::ChaCha20).unwrap())
        .collect();
    for writer in &writers {
        s.scanner.add(writer.inner_key().expose(), "new file's inner key");
    }
    let found = s.scanner.scan();
    assert_eq!(found.ordinary, [""; 0], "new keys");
    for what in ["key of new values", "new file's inner key"] {
        assert!(found.locked.contains(&what), "no {what} in {found:?}");
    }
    println!("new keys     nothing in ordinary memory");

    // The random bytes those were made from. The system's generator may
    // keep a block of them, which is why they are not the keys. So this
    // allows one block of an input in ordinary memory, and nothing else.
    let inputs = INPUTS.take().unwrap();
    assert_eq!(inputs.len(), INPUT_BLOCKS.len());
    for (input, names) in inputs.iter().zip(&INPUT_BLOCKS) {
        for (block, name) in names.iter().enumerate() {
            // Each piece that starts in the block, so also those across the
            // edge to the next one.
            let end = (block * 16 + 16 + OVERLAP).min(64);
            s.scanner.add(&input.expose()[block * 16..end], name);
        }
    }
    let found = s.scanner.scan();
    println!("their input  in ordinary memory: {:?}", found.ordinary);
    for what in &found.ordinary {
        assert!(is_input(what), "{what} is in ordinary memory");
    }
    for names in &INPUT_BLOCKS {
        let kept = names.iter().filter(|name| found.ordinary.contains(name));
        assert!(kept.count() <= 1, "more than a block of one input: {found:?}");
        assert!(
            found.locked.contains(&names[0]),
            "it did not look for {}",
            names[0]
        );
    }
    drop((own, writers, inputs));

    drop((key, value, other, writer));
    let Secrets {
        inner,
        plain,
        scanner,
        ..
    } = s;
    drop((inner, plain));
    let mut found = scanner.scan();
    found.ordinary.retain(|what| !is_input(what));
    assert_eq!(found, Found::default(), "after all is dropped");
}

/// Looks for all that comes from the keys of a file, from now on.
fn look_for_keys(scanner: &Scanner, keys: &FileKeys) {
    let (outer, mac) = keys.secret().split_at(32);
    let mut pieces = scanner.0.pieces.lock().unwrap();
    let add = || {
        pieces.add(outer, "outer key");
        pieces.add(&round_keys(outer)[32..], "outer round keys");
        pieces.add(mac, "MAC key");
        for block in [0, 1, u64::MAX] {
            let key = Sha512::new()
                .chain_update(block.to_le_bytes())
                .chain_update(mac)
                .finalize();
            pieces.add(&key, "MAC key of a block");
            // As HMAC mixes it.
            for with in [0x36, 0x5c] {
                let mut mixed = [with; 64];
                mixed.iter_mut().zip(&key).for_each(|(to, from)| *to ^= from);
                pieces.add(&mixed, "MAC key of a block, mixed");
            }
        }
        Ok(())
    };
    LockedStack::new().unwrap().run(add).unwrap();
}

/// The fifteen round keys of AES-256, one after the other. The first two are
/// the key itself.
#[inline(never)]
fn round_keys(key: &[u8]) -> [u8; 240] {
    let mut sbox = [0x63u8; 256];
    let (mut p, mut q) = (1u8, 1u8);
    loop {
        p ^= (p << 1) ^ if p & 0x80 != 0 { 0x1b } else { 0 };
        q ^= q << 1;
        q ^= q << 2;
        q ^= q << 4;
        q ^= if q & 0x80 != 0 { 0x09 } else { 0 };
        let x = q ^ q.rotate_left(1) ^ q.rotate_left(2) ^ q.rotate_left(3) ^ q.rotate_left(4);
        sbox[p as usize] = x ^ 0x63;
        if p == 1 {
            break;
        }
    }
    let mut out = [0; 240];
    out[..32].copy_from_slice(key);
    for word in 8..60 {
        let mut t = [0, 1, 2, 3].map(|i| out[word * 4 - 4 + i]);
        if word % 8 == 0 {
            t.rotate_left(1);
        }
        if word % 4 == 0 {
            t = t.map(|b| sbox[b as usize]);
        }
        if word % 8 == 0 {
            t[0] ^= 1 << (word / 8 - 1);
        }
        for (i, t) in t.iter().enumerate() {
            out[word * 4 + i] = out[word * 4 + i - 32] ^ t;
        }
    }
    out
}

/// The contents of a file, encrypted under `keys` the plain way. They have the
/// inner key and the plaintext of `secrets`, the latter as a protected
/// attachment. All of it is made in locked memory.
fn contents(secrets: &Secrets, keys: &FileKeys, encoding: Encoding<'_>, xml: &[u8]) -> Vec<u8> {
    let xml_out = if encoding.gzip {
        let mut to = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        to.write_all(xml).unwrap();
        to.finish().unwrap()
    } else {
        xml.to_vec()
    };
    let (inner, plain) = (secrets.inner.expose(), secrets.plain.expose());
    let (inner_len, plain_len) = (inner.len() as u32, plain.len() as u32 + 1);
    let header: [&[u8]; 9] = [
        &[1, 4, 0, 0, 0, 3, 0, 0, 0],
        &[2],
        &inner_len.to_le_bytes(),
        inner,
        &[3],
        &plain_len.to_le_bytes(),
        &[1],
        plain,
        &[0; 5],
    ];
    let header_len: usize = header.iter().map(|part| part.len()).sum();
    // The secrets are in a block of gzip that is not compressed.
    let stored = header_len as u16;
    let size = ((header_len + xml.len()) as u32).to_le_bytes();
    let front = [
        &[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff, 0][..],
        &stored.to_le_bytes(),
        &(!stored).to_le_bytes(),
    ]
    .concat();
    let front = if encoding.gzip { &front[..] } else { &[] };
    let end = if encoding.gzip { 8 } else { 0 };
    let len = front.len() + header_len + xml_out.len() + end;

    let new = ShroudedBytes::new_with_policy(len + 16, Policy::Strict, |_| {});
    let mut buffer = new.unwrap();
    let mut out = vec![0; len + 16];
    let mut out_len = 0;
    let make = || {
        let to = buffer.expose_mut();
        let mut at = 0;
        let mut hash = crc32fast::Hasher::new();
        header.iter().for_each(|part| hash.update(part));
        hash.update(xml);
        let crc = hash.finalize().to_le_bytes();
        let end: [&[u8]; 2] = if encoding.gzip { [&crc, &size] } else { [&[], &[]] };
        for part in [front].iter().chain(&header).chain(&[&xml_out[..]]).chain(&end) {
            to[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        let (key, iv) = (keys.outer(), encoding.iv);
        let sealed = match encoding.cipher {
            OuterCipher::Aes256 => cbc::Encryptor::<aes::Aes256>::new_from_slices(key, iv)
                .unwrap()
                .encrypt_padded::<Pkcs7>(to, len)
                .unwrap(),
            OuterCipher::Twofish => cbc::Encryptor::<twofish::Twofish>::new_from_slices(key, iv)
                .unwrap()
                .encrypt_padded::<Pkcs7>(to, len)
                .unwrap(),
            OuterCipher::ChaCha20 => {
                let mut cipher = chacha20::ChaCha20::new_from_slices(key, iv).unwrap();
                cipher.apply_keystream(&mut to[..len]);
                &to[..len]
            }
        };
        out_len = sealed.len();
        out[..out_len].copy_from_slice(sealed);
        Ok(())
    };
    LockedStack::new().unwrap().run(make).unwrap();
    out.truncate(out_len);
    out
}

/// A MAC under the key of one block, made in locked memory.
fn mac(keys: &FileKeys, block: u64, parts: &[&[u8]]) -> [u8; 32] {
    let mut out = [0; 32];
    let make = || {
        let mut mac = keys.mac(block)?;
        parts.iter().for_each(|part| mac.update(part));
        out.copy_from_slice(&mac.finalize().into_bytes());
        Ok(())
    };
    LockedStack::new().unwrap().run(make).unwrap();
    out
}

/// One block with `contents`, and the empty one.
fn signed(keys: &FileKeys, contents: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for (index, block) in [(0u64, contents), (1, &[])] {
        let size = (block.len() as u32).to_le_bytes();
        out.extend(mac(keys, index, &[&index.to_le_bytes(), &size, block]));
        out.extend(size);
        out.extend(block);
    }
    out
}

#[test]
fn round_keys_are_those_of_the_standard() {
    // From FIPS 197, A.3: the key is 00 to 1f in C.3.
    let key: Vec<u8> = (0..32).collect();
    let all = round_keys(&key);
    let hex: String = all[224..].iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, "24fc79ccbf0979e9371ac23c6d68de36");
}

#[test]
#[ignore = "a child of a test above"]
fn child_checks_a_file() {
    let s = secrets();
    // Another secret of 32 bytes, for the key that a KDF gives.
    let mut transformed = shrouded::ShroudedArray::<32>::new_with_policy(Policy::Strict).unwrap();
    let to = transformed.expose_mut();
    let fill = || fill_random(b"a test's transformed key", to);
    LockedStack::new().unwrap().run(fill).unwrap();
    s.scanner.add(transformed.expose(), "transformed key");
    let transformed = transformed.expose();
    // Longer than a step, so that it is taken up again.
    let xml = b"<xml>text</xml>".repeat(if cfg!(debug_assertions) { 9 } else { 99_999 });

    let kinds = [
        (OuterCipher::Aes256, true),
        (OuterCipher::ChaCha20, false),
        (OuterCipher::Twofish, true),
    ];
    // A scan is slow without optimization.
    let kinds = &kinds[..if cfg!(debug_assertions) { 1 } else { 3 }];
    for &(cipher, gzip) in kinds {
        println!("-- {cipher:?}, compressed: {gzip}");
        let keys = FileKeys::new(b"a seed", transformed).unwrap();
        look_for_keys(&s.scanner, &keys);
        let encoding = Encoding {
            cipher,
            iv: &[5; 16][..cipher.iv_len()],
            gzip,
        };
        let contents = contents(&s, &keys, encoding, &xml);
        let blocks = signed(&keys, &contents);
        let header_mac = mac(&keys, u64::MAX, &[b"header"]);
        drop(keys);
        let found = s.scanner.scan();
        assert_eq!(found.ordinary, [""; 0], "a file that was made");

        let keys = check("file keys", &s, &["transformed key", "outer key"], || {
            FileKeys::new(b"a seed", transformed).unwrap()
        });
        check("check_header", &s, &["MAC key"], || {
            assert!(keys.check_header(b"header", &header_mac).unwrap())
        });
        let data = check("read_blocks", &s, &["MAC key"], || {
            keys.read_blocks(&blocks, &|| true).unwrap()
        });
        assert!(data == contents);
        // The stack still has what is overwritten in the rest.
        let payload = check("read_payload", &s, &["outer key", "inner key"], || {
            keys.read_payload(encoding, &data, &|| true).unwrap()
        });
        assert!(*payload.xml == xml);
        match &payload.attachments[..] {
            [Attachment::Sealed(value)] => {
                assert!(value.reveal().unwrap().expose() == s.plain.expose())
            }
            _ => panic!("not one protected attachment"),
        }
        assert!(payload.key.is_some());
    }
    drop((s.inner, s.plain));
    let found = s.scanner.scan();
    assert_eq!(found.ordinary, [""; 0], "at the end");
    assert_eq!(found.locked, ["transformed key"], "at the end");
}

/// Checks that `call`, in ordinary memory, has `expected` there while it runs
/// and leaves `held` there, no less and no more.
fn check_ordinary<R>(
    name: &str,
    secrets: &Secrets,
    expected: &[&str],
    held: &[&str],
    call: impl FnOnce() -> R,
) -> R {
    let (inside, after, result) = watch(secrets, call);
    for what in expected {
        let there = inside.iter().any(|found| found.ordinary.contains(what));
        assert!(there, "{name}: no {what} while it ran in {inside:?}");
    }
    assert_eq!(after.ordinary, held, "{name}, after it");
    println!("{name:<12} leaves {held:?}");
    result
}

#[test]
#[ignore = "a child of a test above"]
fn child_checks_ordinary_memory() {
    let s = secrets();
    assert_eq!(s.scanner.scan().ordinary, [""; 0], "before anything ran");
    // For the crate. The scanner has its own locked memory.
    crate::refusal::turn_on();

    let opening = ["stream key", "plaintext"];
    let key = check_ordinary("file key", &s, &["stream key"], &["stream key"], || {
        Arc::new(StreamKey::new(Cipher::ChaCha20, s.inner.expose()).unwrap())
    });
    assert_eq!(crate::protection(), crate::Protection::EncryptedOnly);
    let value = SealedValue::from_file(&key, AT, s.sealed.clone());
    let revealed = check_ordinary("reveal", &s, &opening, &["plaintext", "stream key"], || {
        value.reveal().unwrap()
    });
    assert!(revealed.expose() == s.plain.expose());
    drop(revealed);
    assert_eq!(s.scanner.scan().ordinary, ["stream key"], "a dropped value");

    let held = ["stream key"];
    // Append, seal and reveal_text end with the plaintext overwritten.
    check_ordinary("sha256", &s, &opening, &held, || value.sha256(b"prefix").unwrap());
    let other = SealedValue::from_file(&key, AT + 1, s.sealed.clone());
    check_ordinary("is_same", &s, &opening, &held, || {
        assert!(!value.is_same(&other).unwrap())
    });
    let mut writer = StreamWriter::new(Cipher::ChaCha20).unwrap();
    check_ordinary("append", &s, &held, &held, || writer.append(&value).unwrap());
    let new = check_ordinary("seal", &s, &held, &held, || {
        SealedValue::seal(s.plain.expose()).unwrap()
    });
    // This one ends with an error, after it has opened the value.
    let _ = check_ordinary("reveal_text", &s, &held, &held, || value.reveal_text());
    drop((key, value, other, writer, new));
    assert_eq!(s.scanner.scan().ordinary, [""; 0], "after the key is dropped");

    let transformed = [7; 32];
    let xml = b"<xml>text</xml>".repeat(9);
    let keys = FileKeys::new(b"a seed", &transformed).unwrap();
    look_for_keys(&s.scanner, &keys);
    let encoding = Encoding {
        cipher: OuterCipher::Aes256,
        iv: &[5; 16],
        gzip: true,
    };
    let contents = contents(&s, &keys, encoding, &xml);
    let blocks = signed(&keys, &contents);
    drop(keys);
    assert_eq!(s.scanner.scan().ordinary, [""; 0], "a file that was made");
    let mut held = vec!["MAC key", "outer key"];
    let keys = check_ordinary("file keys", &s, &["outer key"], &held, || {
        FileKeys::new(b"a seed", &transformed).unwrap()
    });
    let data = check_ordinary("read_blocks", &s, &["MAC key"], &held, || {
        keys.read_blocks(&blocks, &|| true).unwrap()
    });
    // Without instructions for AES, the round keys have another form.
    let expected: &[_] = if cfg!(target_arch = "arm") {
        &["outer key", "inner key"]
    } else {
        &["outer key", "outer round keys", "inner key"]
    };
    // The key of its values is the caller's now.
    held.push("stream key");
    let payload = check_ordinary("read_payload", &s, expected, &held, || {
        keys.read_payload(encoding, &data, &|| true).unwrap()
    });
    assert!(*payload.xml == xml);
    match &payload.attachments[..] {
        [Attachment::Sealed(value)] => assert!(value.reveal().unwrap().expose() == s.plain.expose()),
        _ => panic!("not one protected attachment"),
    }
    held.clear();
    drop((keys, payload));
    assert_eq!(s.scanner.scan().ordinary, held, "after all is dropped");
}

#[test]
#[ignore = "a child of a test above"]
fn child_finds_what_is_there() {
    let s = secrets();
    let copy = black_box(s.plain.expose().to_vec());
    assert_eq!(s.scanner.scan().ordinary, ["plaintext"]);
    drop(copy);

    // A page of the program's own file, until something is written to it.
    let s = secrets();
    for (to, from) in COPY.iter().zip(s.plain.expose()) {
        to.store(*from, Ordering::Relaxed);
    }
    black_box(&COPY);
    assert_eq!(s.scanner.scan().ordinary, ["plaintext"], "in a static");
    COPY.iter().for_each(|to| to.store(0, Ordering::Relaxed));

    let s = secrets();
    let mut inside = Found::default();
    on_the_ordinary_stack(&s.inner, &s.sealed, || inside = s.scanner.scan());
    println!("an ordinary call has {:?} in ordinary memory", inside.ordinary);
    for what in ["stream key", "plaintext"] {
        assert!(inside.ordinary.contains(&what), "no {what} in {inside:?}");
    }
    // What is left depends on the compiler.
    println!("an ordinary call leaves {:?}", s.scanner.scan().ordinary);
}

static COPY: [AtomicU8; VALUE] = [const { AtomicU8::new(7) }; VALUE];

/// The same work as a reveal, where most programs do it. `look` runs before
/// it returns.
#[inline(never)]
fn on_the_ordinary_stack(inner: &ShroudedBytes, sealed: &[u8], look: impl FnOnce()) {
    let hash = Sha512::digest(inner.expose());
    let mut cipher = chacha20::ChaCha20::new_from_slices(&hash[..32], &hash[32..44]).unwrap();
    cipher.seek(AT);
    let mut plain = [0u8; VALUE];
    plain.copy_from_slice(sealed);
    cipher.apply_keystream(&mut plain);
    black_box((&hash, &plain));
    look();
    black_box((&hash, &plain));
}

#[cfg(target_os = "linux")]
mod system {
    use super::Region;
    use std::os::unix::fs::FileExt;

    /// Where the kernel has address 0 of an emulated program, as QEMU was
    /// told. QEMU passes the locks on to the kernel, and the files below
    /// show the kernel's addresses. For a program that runs by itself, 0.
    fn base() -> u64 {
        std::env::var("QEMU_GUEST_BASE").map_or(0, |base| {
            u64::from_str_radix(base.trim_start_matches("0x"), 16).unwrap()
        })
    }

    pub(super) fn regions() -> Vec<Region> {
        let base = base();
        // Leaves out the emulator's own memory. It has the registers.
        let ours = |at: u64| usize::try_from(at.checked_sub(base)?).ok();
        let mut out: Vec<Region> = Vec::new();
        let mut readable = false;
        for line in std::fs::read_to_string("/proc/self/smaps").unwrap().lines() {
            let mut words = line.split_ascii_whitespace();
            let first = words.next().unwrap_or_default();
            if first == "VmFlags:" {
                let flags: Vec<_> = words.collect();
                if readable && flags.contains(&"pf") {
                    // The kernel's own page, which nothing here can write.
                    out.pop();
                } else if readable {
                    out.last_mut().unwrap().locked = flags.contains(&"lo");
                }
            } else if let Some((start, end)) = first.split_once('-') {
                let hex = |text| ours(u64::from_str_radix(text, 16).unwrap());
                readable = false;
                if let (Some(start), Some(end)) = (hex(start), hex(end)) {
                    readable = words.next().unwrap().starts_with('r');
                    if readable {
                        out.push(Region {
                            start,
                            end,
                            locked: false,
                            about: line.to_owned(),
                        });
                    }
                }
            }
        }
        out
    }

    pub(super) fn read(at: usize, to: &mut [u8]) -> bool {
        let memory = std::fs::File::open("/proc/self/mem").unwrap();
        memory.read_exact_at(to, base() + at as u64).is_ok()
    }

    /// Only Windows was seen to free memory during a scan.
    pub(super) fn is_freed(_: usize) -> bool {
        false
    }
}

#[cfg(target_os = "macos")]
mod system {
    use super::Region;
    use mach2::kern_return::KERN_SUCCESS;
    use mach2::traps::mach_task_self;
    use mach2::vm::{mach_vm_read_overwrite, mach_vm_region};
    use mach2::vm_prot::{VM_PROT_READ, VM_PROT_WRITE};
    use mach2::vm_region::{vm_region_basic_info_64, VM_REGION_BASIC_INFO_64};

    /// Leaves out what this process never wrote, so where no secret can be:
    /// memory it could not even make writable, and pages that still are what
    /// their file has. The system's libraries are gigabytes of both.
    pub(super) fn regions() -> Vec<Region> {
        let mut out = Vec::new();
        let mut at = 0;
        loop {
            let (mut size, mut object) = (0, 0);
            let mut info = vm_region_basic_info_64::default();
            let mut count = vm_region_basic_info_64::count();
            // SAFETY: every pointer is to a live local, and `count` says how
            // long `info` is.
            let status = unsafe {
                mach_vm_region(
                    mach_task_self(),
                    &mut at,
                    &mut size,
                    VM_REGION_BASIC_INFO_64,
                    std::ptr::from_mut(&mut info).cast(),
                    &mut count,
                    &mut object,
                )
            };
            if status != KERN_SUCCESS {
                return out;
            }
            if info.protection & VM_PROT_READ != 0 && info.max_protection & VM_PROT_WRITE != 0 {
                let (start, end) = (at as usize, (at + size) as usize);
                // How often the program asked for the lock.
                let locked = info.user_wired_count > 0;
                if locked {
                    let about = String::new();
                    out.push(Region {
                        start,
                        end,
                        locked,
                        about,
                    });
                } else {
                    push_written(start, end, &mut out);
                }
            }
            at += size;
        }
    }

    /// Adds the parts of an unlocked region that this process may have
    /// written.
    fn push_written(start: usize, end: usize, out: &mut Vec<Region>) {
        // From `sys/mman.h`: changed, by this process or another; written
        // out; copied when it was written; or with no file behind it.
        const WRITTEN: u8 = 0x4 | 0x10 | 0x20 | 0x40 | 0x80;
        // SAFETY: takes a plain number.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let mut pages = vec![0u8; (end - start).div_ceil(page).min(1 << 16)];
        for from in (start..end).step_by(pages.len() * page) {
            let len = (end - from).min(pages.len() * page);
            // SAFETY: the kernel writes one byte for each page to `pages`.
            let asked = unsafe { libc::mincore(from as *const _, len, pages.as_mut_ptr().cast()) };
            for (i, flags) in pages.iter().take(len.div_ceil(page)).enumerate() {
                if asked == 0 && flags & WRITTEN == 0 {
                    continue;
                }
                let start = from + i * page;
                match out.last_mut() {
                    Some(last) if last.end == start && !last.locked => last.end += page,
                    _ => out.push(Region {
                        start,
                        end: start + page,
                        locked: false,
                        about: format!("the region from {from:x}, page flags {flags:x}"),
                    }),
                }
            }
        }
    }

    pub(super) fn read(at: usize, to: &mut [u8]) -> bool {
        let mut read = 0;
        // SAFETY: the kernel writes at most `to.len()` bytes to `to`, and
        // returns an error for memory that cannot be read.
        let status = unsafe {
            let to_address = to.as_mut_ptr() as u64;
            mach_vm_read_overwrite(
                mach_task_self(),
                at as u64,
                to.len() as u64,
                to_address,
                &mut read,
            )
        };
        status == KERN_SUCCESS && read as usize == to.len()
    }

    /// Only Windows was seen to free memory during a scan.
    pub(super) fn is_freed(_: usize) -> bool {
        false
    }
}

#[cfg(windows)]
pub(crate) mod system {
    use super::Region;
    use std::mem::size_of;
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows_sys::Win32::System::Memory::{
        VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_GUARD, PAGE_NOACCESS,
    };
    use windows_sys::Win32::System::ProcessStatus::{QueryWorkingSetEx, PSAPI_WORKING_SET_EX_INFORMATION};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, SetProcessWorkingSetSize};

    const PAGE: usize = 4096;
    /// In what `QueryWorkingSetEx` says of a page: it is there, and it is
    /// locked.
    const VALID: usize = 1;
    const LOCKED: usize = 1 << 22;

    /// The tests need more locked memory than a process has at first.
    pub(crate) fn allow_more_locks() {
        // SAFETY: changes only how much memory this process may lock.
        let set = unsafe { SetProcessWorkingSetSize(GetCurrentProcess(), 16 << 20, 64 << 20) };
        assert_ne!(set, 0);
    }

    /// What the system says of the memory around an address. None after the
    /// last.
    fn query(at: usize) -> Option<MEMORY_BASIC_INFORMATION> {
        // SAFETY: plain data, for which zero is a value.
        let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let size = size_of::<MEMORY_BASIC_INFORMATION>();
        // SAFETY: `info` is a live local of the size given.
        let filled = unsafe { VirtualQuery(at as *const _, &mut info, size) };
        (filled != 0).then_some(info)
    }

    /// Whether the page has no memory now. It had when it was listed.
    pub(super) fn is_freed(at: usize) -> bool {
        query(at).is_none_or(|info| info.State != MEM_COMMIT)
    }

    pub(super) fn regions() -> Vec<Region> {
        let mut out: Vec<Region> = Vec::new();
        let mut at = 0usize;
        loop {
            let Some(info) = query(at) else {
                return out;
            };
            let (start, end) = (
                info.BaseAddress as usize,
                info.BaseAddress as usize + info.RegionSize,
            );
            if info.State == MEM_COMMIT && info.Protect & (PAGE_GUARD | PAGE_NOACCESS) == 0 {
                for start in (start..end).step_by(PAGE) {
                    let flags = working_set_flags(start);
                    let locked = flags & VALID != 0 && flags & LOCKED != 0;
                    match out.last_mut() {
                        Some(last) if last.end == start && last.locked == locked => last.end += PAGE,
                        _ => out.push(Region {
                            start,
                            end: start + PAGE,
                            locked,
                            about: format!(
                                "type {:x}, allocated at {:p}, protection {:x}, working set {flags:x}",
                                info.Type, info.AllocationBase, info.Protect
                            ),
                        }),
                    }
                }
            }
            at = end;
        }
    }

    fn working_set_flags(page: usize) -> usize {
        // SAFETY: plain data, for which zero is a value.
        let mut info: PSAPI_WORKING_SET_EX_INFORMATION = unsafe { std::mem::zeroed() };
        info.VirtualAddress = page as *mut _;
        let size = size_of::<PSAPI_WORKING_SET_EX_INFORMATION>() as u32;
        // SAFETY: `info` is a live local of the size given.
        let asked = unsafe { QueryWorkingSetEx(GetCurrentProcess(), (&raw mut info).cast(), size) };
        assert_ne!(asked, 0);
        // SAFETY: both members of the union are the same plain number.
        unsafe { info.VirtualAttributes.Flags }
    }

    pub(super) fn read(at: usize, to: &mut [u8]) -> bool {
        let mut read = 0;
        // SAFETY: the system writes at most `to.len()` bytes to `to`, and
        // returns an error for memory that cannot be read.
        let status = unsafe {
            ReadProcessMemory(
                GetCurrentProcess(),
                at as *const _,
                to.as_mut_ptr().cast(),
                to.len(),
                &mut read,
            )
        };
        status != 0 && read == to.len()
    }
}
