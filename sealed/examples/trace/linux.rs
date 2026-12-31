//! The tracer itself.
// CI runs it by itself. A coverage run sees only its tests.
#![cfg(not(tarpaulin_include))]

use std::collections::{BTreeMap, HashMap};
use std::hint::black_box;
use std::io::{Read, Write as _};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt};
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use flate2::write::GzEncoder;
use hmac::{Hmac, KeyInit, Mac};
use sealed_values::{Cipher, Encoding, FileKeys, NewAttachment, OuterCipher, PayloadWriter};
use sealed_values::{SealedValue, StreamKey, StreamWriter};
use sha2::{Digest, Sha256, Sha512};
use shrouded::{Expose, ExposeMut, ShroudedBytes};

const VALUE: usize = 40;
const PREFIX: &[u8] = b"prefix";
const AT: u64 = 1000;
/// The two pipes of a child besides its input.
const FROM_PARENT: i32 = 19;
const TO_PARENT: i32 = 20;
/// Of the files that are read. A new one gets its own.
const SEED: &[u8] = b"a seed";
const IV: [u8; 16] = [5; 16];
const XML: &[u8] = b"<xml>some text, some more text</xml>";
const HEADER: &[u8] = b"a header";
const ALL: [&str; 16] = [
    "ordinary",
    "scrubbed",
    "leak",
    "reveal",
    "reveal_text",
    "reveal_text_lossy",
    "file_key",
    "seal",
    "append",
    "is_same",
    "sha256",
    "file_keys",
    "check_header",
    "read_blocks",
    "read_payload",
    "write",
];
/// The same work without this crate, to see that the tracer finds it.
const CONTROLS: [&str; 2] = ["ordinary", "scrubbed"];
/// A reveal that also writes four bytes made from the value to ordinary
/// memory. No search for pieces finds those. Only the comparison of two runs
/// can.
const LEAK: &str = "leak";

pub fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("child") {
        return child(&args[2]);
    }
    let mut good = true;
    for operation in ALL {
        if args.get(1).is_none_or(|a| a == operation) {
            good &= parent(operation);
        }
    }
    if !good {
        eprintln!("a secret was in ordinary memory, or a control showed none");
        std::process::exit(1);
    }
}

// ---- the child ----

/// The cipher in a box, the output in a vector, all in ordinary memory.
#[inline(never)]
fn ordinary(inner: &[u8], sealed: &[u8]) -> usize {
    let hash = Sha512::digest(inner);
    let mut cipher = Box::new(chacha20::ChaCha20::new_from_slices(&hash[..32], &hash[32..44]).unwrap());
    cipher.seek(AT);
    let mut plain = sealed.to_vec();
    cipher.apply_keystream(&mut plain);
    let len = black_box(&plain).len();
    plain.fill(0);
    black_box(&plain);
    len
}

/// The key and the output in locked memory, the work on the ordinary stack.
#[inline(never)]
fn on_this_stack(inner: &[u8], plain: &mut [u8]) {
    let hash = Sha512::digest(inner);
    let mut cipher = chacha20::ChaCha20::new_from_slices(&hash[..32], &hash[32..44]).unwrap();
    cipher.seek(AT);
    cipher.apply_keystream(plain);
}

#[inline(never)]
fn scrub() {
    let area = [0u8; 16 << 10];
    black_box(&area);
}

/// Overwrites the stack that an operation is about to use. What the set-up
/// left there is public, such as the MAC of a header, but not the same in the
/// two runs. A result is moved with its unused bytes, so with old ones.
#[inline(never)]
fn clear_the_stack() {
    let area = [0u8; 128 << 10];
    black_box(&area);
}

/// Ordinary memory that the last bytes of a secret go to, in a form of their
/// own.
static LEAKED: AtomicU32 = AtomicU32::new(0);

#[inline(never)]
fn leak(plain: &[u8]) {
    let last = plain.last_chunk::<4>().unwrap();
    LEAKED.store(!u32::from_ne_bytes(*last), Ordering::Relaxed);
    // Or the compiler leaves out the store, as nothing loads it.
    black_box(&LEAKED);
}

fn child(operation: &str) {
    // Else a return address on the stack has a signature that differs from
    // run to run. An error only says that the processor makes none. Nothing
    // returns to a function that began before this.
    #[cfg(target_arch = "aarch64")]
    // SAFETY: takes plain numbers.
    unsafe {
        const PR_PAC_SET_ENABLED_KEYS: libc::c_int = 60;
        libc::prctl(PR_PAC_SET_ENABLED_KEYS, 0xf_usize, 0_usize, 0_usize, 0_usize);
    }
    let mut secrets = ShroudedBytes::new_with(96 + VALUE, |to| {
        std::io::stdin().lock().get_mut_locked(to);
    })
    .unwrap();
    let (inner, rest) = secrets.expose_mut().split_at_mut(64);
    let (transformed, plain) = rest.split_at_mut(32);
    let transformed: &[u8; 32] = (&*transformed).try_into().unwrap();
    let mut sealed = [0u8; VALUE];
    // SAFETY: the parent gave this process both, and nothing else uses them.
    let (mut from_parent, mut to_parent) = unsafe {
        (
            std::fs::File::from_raw_fd(FROM_PARENT),
            std::fs::File::from_raw_fd(TO_PARENT),
        )
    };
    from_parent.read_exact(&mut sealed).unwrap();
    let mut signed = Vec::new();
    from_parent.read_to_end(&mut signed).unwrap();

    // Everything an operation makes only once is made before.
    let new_key = |inner: &[u8]| StreamKey::new(Cipher::ChaCha20, inner).unwrap();
    let value = SealedValue::from_file(&Arc::new(new_key(inner)), AT, sealed.to_vec());
    let other = SealedValue::from_file(&Arc::new(new_key(inner)), AT, sealed.to_vec());
    // The first byte is never the start of a character now.
    let mut changed = sealed.to_vec();
    changed[0] ^= 0x80;
    let broken = SealedValue::from_file(&Arc::new(new_key(inner)), AT, changed);
    let mut out = ShroudedBytes::new_with(VALUE, |_| {}).unwrap();
    let keep = SealedValue::seal(b"warm").unwrap();
    let mut writer = StreamWriter::new(Cipher::ChaCha20).unwrap();
    drop(writer.append(&keep).unwrap());
    keep.reveal_text().unwrap();
    keep.is_same(&SealedValue::seal(b"warm").unwrap()).unwrap();
    keep.sha256(b"").unwrap();
    out.expose_mut().copy_from_slice(&sealed);

    let secret = SealedValue::seal(plain).unwrap();
    let new_writer = || PayloadWriter::new(transformed, OuterCipher::Aes256, Some(Cipher::ChaCha20)).unwrap();
    let write = |writer: PayloadWriter| {
        let secret = NewAttachment::Sealed(&secret);
        let mac = writer.header_mac(HEADER).unwrap();
        (mac, writer.write(true, &[secret], XML).unwrap())
    };
    let new = new_writer();
    let seed = new.seed().to_vec();
    let (mac, _) = write(new);
    let keys = FileKeys::new(&seed, transformed).unwrap();
    let encoding = Encoding {
        cipher: OuterCipher::Aes256,
        iv: &IV,
        gzip: true,
    };
    let of_parent = FileKeys::new(SEED, transformed).unwrap();
    let contents = of_parent.read_blocks(&signed, &|| true).unwrap();
    let read = || of_parent.read_payload(encoding, &contents, &|| true).unwrap();
    let mut made = Vec::new();
    if operation == "write" {
        drop(read());
    }

    clear_the_stack();
    stop();
    match operation {
        "ordinary" => {
            black_box(ordinary(inner, &sealed));
        }
        "scrubbed" => {
            on_this_stack(inner, out.expose_mut());
            scrub();
        }
        LEAK => leak(value.reveal().unwrap().expose()),
        "reveal" => drop(black_box(value.reveal().unwrap())),
        "reveal_text" => drop(black_box(value.reveal_text().unwrap())),
        "reveal_text_lossy" => drop(black_box(broken.reveal_text_lossy().unwrap())),
        "file_key" => drop(black_box(new_key(inner))),
        "seal" => drop(black_box(SealedValue::seal(plain).unwrap())),
        "append" => drop(black_box(writer.append(&value).unwrap())),
        "is_same" => {
            black_box(value.is_same(&other).unwrap());
        }
        "sha256" => {
            black_box(value.sha256(PREFIX).unwrap());
        }
        "file_keys" => drop(black_box(FileKeys::new(SEED, transformed).unwrap())),
        "check_header" => assert!(keys.check_header(HEADER, &mac).unwrap()),
        "read_blocks" => drop(black_box(of_parent.read_blocks(&signed, &|| true).unwrap())),
        "read_payload" => drop(black_box(read())),
        "write" => {
            let writer = new_writer();
            made.extend(writer.seed());
            made.extend(writer.iv());
            made.extend(write(writer).1);
        }
        other => panic!("{other}"),
    }
    stop();
    // For the parent, which learns the new keys from the file.
    to_parent.write_all(&made).unwrap();
    drop((keep, value, other, broken, writer));
    std::process::exit(0);
}

trait ReadLocked {
    fn get_mut_locked(&mut self, to: &mut [u8]);
}
impl ReadLocked for std::io::StdinLock<'_> {
    /// Reads with the system call, as `Stdin` has a buffer of its own.
    fn get_mut_locked(&mut self, to: &mut [u8]) {
        let mut at = 0;
        while at < to.len() {
            // SAFETY: the range is the rest of `to`.
            let n = unsafe { libc::read(0, to[at..].as_mut_ptr().cast(), to.len() - at) };
            assert!(n > 0);
            at += n as usize;
        }
    }
}

#[inline(never)]
fn stop() {
    // SAFETY: a trap that the parent catches and steps over.
    unsafe {
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        std::arch::asm!("int3");
        #[cfg(target_arch = "aarch64")]
        std::arch::asm!("brk #0");
    }
}

// ---- the parent ----

struct Secrets {
    inner: Vec<u8>,
    /// The key that a KDF gave for a file.
    transformed: Vec<u8>,
    plain: Vec<u8>,
    sealed: Vec<u8>,
    /// The encrypted contents of a file, with `inner` as its inner key and
    /// `plain` as an attachment.
    contents: Vec<u8>,
    /// The same in blocks with their MACs.
    signed: Vec<u8>,
    pieces: Pieces,
}

/// Each 8-byte piece to look for, and what it is a piece of.
type Pieces = HashMap<u64, &'static str>;

fn add(pieces: &mut Pieces, bytes: &[u8], what: &'static str) {
    for piece in bytes.windows(8) {
        pieces.insert(u64::from_ne_bytes(piece.try_into().unwrap()), what);
    }
}

/// All that comes from the keys of a file. Returns the one for its contents.
fn add_file_keys(pieces: &mut Pieces, seed: &[u8], transformed: &[u8]) -> Vec<u8> {
    let outer = Sha256::digest([seed, transformed].concat()).to_vec();
    let mac = Sha512::digest([seed, transformed, &[1]].concat());
    add(pieces, &outer, "outer key");
    add(pieces, &round_keys(&outer)[32..], "outer round keys");
    add(pieces, &mac, "MAC key");
    for block in [0, 1, u64::MAX] {
        let key = Sha512::digest([&block.to_le_bytes(), &mac[..]].concat());
        add(pieces, &key, "MAC key of a block");
        // As HMAC mixes it.
        for with in [0x36, 0x5c] {
            let mixed: Vec<u8> = key.iter().map(|b| b ^ with).collect();
            add(pieces, &mixed, "MAC key of a block, mixed");
        }
    }
    outer
}

/// The fifteen round keys of AES-256, one after the other. The first two are
/// the key itself.
fn round_keys(key: &[u8]) -> Vec<u8> {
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
    let mut words: Vec<[u8; 4]> = key.chunks(4).map(|c| c.try_into().unwrap()).collect();
    for i in 8..60 {
        let mut t = words[i - 1];
        if i % 8 == 0 {
            t.rotate_left(1);
        }
        if i % 4 == 0 {
            t = t.map(|b| sbox[b as usize]);
        }
        if i % 8 == 0 {
            t[0] ^= 1 << (i / 8 - 1);
        }
        let back = words[i - 8];
        words.push([0, 1, 2, 3].map(|j| t[j] ^ back[j]));
    }
    words.concat()
}

/// One block with `contents`, and the empty one.
fn signed(transformed: &[u8], contents: &[u8]) -> Vec<u8> {
    let mac = Sha512::digest([SEED, transformed, &[1]].concat());
    let mut out = Vec::new();
    for (index, block) in [(0u64, contents), (1, &[])] {
        let len = (block.len() as u32).to_le_bytes();
        let key = Sha512::digest([&index.to_le_bytes(), &mac[..]].concat());
        let mac = Hmac::<Sha256>::new_from_slice(&key)
            .unwrap()
            .chain_update(index.to_le_bytes())
            .chain_update(len)
            .chain_update(block);
        out.extend(mac.finalize().into_bytes());
        out.extend(len);
        out.extend(block);
    }
    out
}

fn field(kind: u8, data: &[u8]) -> Vec<u8> {
    [&[kind][..], &(data.len() as u32).to_le_bytes(), data].concat()
}

/// The secrets of a file that a child wrote, which it sent with its seed and
/// its IV in front.
fn pieces_of_new_file(made: &[u8], transformed: &[u8], plain: &[u8]) -> Pieces {
    let mut pieces = HashMap::new();
    let (seed, rest) = made.split_at(32);
    let (iv, blocks) = rest.split_at(16);
    let outer = add_file_keys(&mut pieces, seed, transformed);
    // One block, and the empty one.
    let contents = &blocks[36..blocks.len() - 36];
    let zipped = cbc::Decryptor::<aes::Aes256>::new_from_slices(&outer, iv)
        .unwrap()
        .decrypt_padded_vec::<Pkcs7>(contents)
        .unwrap();
    let mut payload = Vec::new();
    flate2::read::GzDecoder::new(&zipped[..])
        .read_to_end(&mut payload)
        .unwrap();
    let inner = &payload[14..78];
    assert!(payload[78..].starts_with(&field(3, &[&[1], plain].concat())));
    add(&mut pieces, inner, "inner key");
    add(&mut pieces, &Sha512::digest(inner), "stream key");
    pieces
}

fn secrets() -> Secrets {
    let mut inner = vec![0u8; 64];
    getrandom::fill(&mut inner).unwrap();
    // Text, as an operation asks for that. With its top bit set, the first
    // byte is one that only continues a character. Others would take other
    // steps.
    let mut plain = vec![0u8; VALUE];
    getrandom::fill(&mut plain).unwrap();
    plain.iter_mut().for_each(|b| *b = b'0' + *b % 64);
    plain[0] = b'0' + plain[0] % 16;
    let hash = Sha512::digest(&inner);
    let mut cipher = chacha20::ChaCha20::new_from_slices(&hash[..32], &hash[32..44]).unwrap();
    let mut sealed = plain.clone();
    cipher.seek(AT);
    cipher.apply_keystream(&mut sealed);

    let mut transformed = vec![0u8; 32];
    getrandom::fill(&mut transformed).unwrap();
    let mut pieces = HashMap::new();
    let outer = add_file_keys(&mut pieces, SEED, &transformed);
    let payload = [
        field(1, &3u32.to_le_bytes()),
        field(2, &inner),
        field(3, &[&[1], &plain[..]].concat()),
        field(0, b""),
        XML.to_vec(),
    ];
    // In a stored block, so that the keys are in it as they are.
    let mut zip = GzEncoder::new(Vec::new(), flate2::Compression::none());
    zip.write_all(&payload.concat()).unwrap();
    let contents = cbc::Encryptor::<aes::Aes256>::new_from_slices(&outer, &IV)
        .unwrap()
        .encrypt_padded_vec::<Pkcs7>(&zip.finish().unwrap());

    let mut add = |bytes: &[u8], what| add(&mut pieces, bytes, what);
    add(&transformed, "transformed key");
    add(&inner, "inner key");
    add(&hash, "stream key");
    add(&plain, "plaintext");
    for block in AT / 64..AT / 64 + 8 {
        for (round, state) in rounds(&hash, block as u32).iter().enumerate() {
            // Each row alone, as a vector register holds one row.
            for row in state.chunks(16).skip(usize::from(round == 0)) {
                if round == 0 && row == &state[48..] {
                    continue; // the counter and the nonce of block 0
                }
                add(row, if round == 21 { "key stream" } else { "cipher state" });
            }
        }
    }
    Secrets {
        signed: signed(&transformed, &contents),
        inner,
        transformed,
        plain,
        sealed,
        contents,
        pieces,
    }
}

/// The state before the first round, after each of the 20, and the block.
fn rounds(hash: &[u8], counter: u32) -> Vec<Vec<u8>> {
    let word = |b: &[u8]| u32::from_le_bytes(b.try_into().unwrap());
    let mut x: Vec<u32> = [0x61707865u32, 0x3320646e, 0x79622d32, 0x6b206574].to_vec();
    x.extend(hash[..32].chunks(4).map(word));
    x.push(counter);
    x.extend(hash[32..44].chunks(4).map(word));
    let first = x.clone();
    let bytes = |x: &[u32]| x.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>();
    let mut out = vec![bytes(&x)];
    let quarter = |x: &mut [u32], a: usize, b: usize, c: usize, d: usize| {
        for (a, b, d, r) in [(a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)] {
            x[a] = x[a].wrapping_add(x[b]);
            x[d] = (x[d] ^ x[a]).rotate_left(r);
        }
    };
    for round in 0..20 {
        for i in 0..4 {
            let shift = if round % 2 == 0 { 0 } else { 1 };
            quarter(
                &mut x,
                i,
                4 + (i + shift) % 4,
                8 + (i + 2 * shift) % 4,
                12 + (i + 3 * shift) % 4,
            );
        }
        out.push(bytes(&x));
    }
    let sum: Vec<u32> = x.iter().zip(&first).map(|(a, b)| a.wrapping_add(*b)).collect();
    out.push(bytes(&sum));
    out
}

struct Run {
    /// The address of the instruction at each step.
    path: Vec<u64>,
    /// How many of those were a whole atomic operation, on ARM.
    sequences: usize,
    /// How often such an operation ran again, as its store had failed.
    again: usize,
    /// All of ordinary memory at the start, and again each time it became
    /// other memory.
    whole: Vec<Whole>,
    /// Every change to ordinary memory.
    writes: Vec<Write>,
    /// The same with 7 bytes more on each side, for keys that are not known
    /// until the end.
    around: Vec<Vec<u8>>,
    /// What was found, with the first and last step it was there.
    found: BTreeMap<&'static str, (usize, usize, usize)>,
    left_in_memory: Vec<&'static str>,
    left_in_registers: Vec<&'static str>,
}

struct Whole {
    /// It is so after this many steps.
    step: usize,
    regions: Vec<(u64, usize)>,
    bytes: Vec<u8>,
}

/// What a step changed in one page. Bytes that were there before are not
/// known to be written.
struct Write {
    step: usize,
    /// Where it is in the bytes of [`Whole`].
    at: usize,
    bytes: Vec<u8>,
}

/// The memory of the child that is writable and not locked.
struct Ordinary {
    regions: Vec<(u64, usize)>,
    now: Vec<u8>,
    before: Vec<u8>,
}

impl Ordinary {
    fn new(pid: i32) -> Self {
        let mut memory = Self {
            regions: ordinary_regions(pid),
            now: Vec::new(),
            before: Vec::new(),
        };
        memory.read(pid);
        memory
    }

    fn read(&mut self, pid: i32) {
        std::mem::swap(&mut self.now, &mut self.before);
        let len = self.regions.iter().map(|r| r.1).sum();
        self.now.resize(len, 0);
        let local = libc::iovec {
            iov_base: self.now.as_mut_ptr().cast(),
            iov_len: len,
        };
        let remote: Vec<libc::iovec> = self
            .regions
            .iter()
            .map(|r| libc::iovec {
                iov_base: r.0 as *mut _,
                iov_len: r.1,
            })
            .collect();
        // SAFETY: `now` has room for all of the regions.
        let n = unsafe { libc::process_vm_readv(pid, &local, 1, remote.as_ptr(), remote.len() as _, 0) };
        assert_eq!(n as usize, len, "{}", std::io::Error::last_os_error());
    }

    fn whole(&self, step: usize) -> Whole {
        Whole {
            step,
            regions: self.regions.clone(),
            bytes: self.now.clone(),
        }
    }

    /// The part of each page that the last step changed.
    fn changes(&self) -> Vec<(usize, usize)> {
        if self.now == self.before {
            return Vec::new();
        }
        let pages = self.now.chunks(4096).zip(self.before.chunks(4096)).enumerate();
        pages
            .filter_map(|(page, (a, b))| {
                let differs = |(a, b): (&u8, &u8)| a != b;
                let first = a.iter().zip(b).position(differs)?;
                let last = a.iter().zip(b).rposition(differs)?;
                Some((page * 4096 + first, page * 4096 + last + 1))
            })
            .collect()
    }
}

/// The address of a byte of these regions.
fn address(regions: &[(u64, usize)], mut offset: usize) -> u64 {
    for r in regions {
        if offset < r.1 {
            return r.0 + offset as u64;
        }
        offset -= r.1;
    }
    unreachable!()
}

/// A place that one step wrote to, and what the two runs then have there.
#[derive(Debug, PartialEq)]
struct Difference {
    step: usize,
    address: u64,
    bytes: [Vec<u8>; 2],
}

/// Every step after which the two runs have other bytes where either of them
/// changed one. An error says that they did not take the same steps.
///
/// It does not compare the changes themselves. Freed memory still has old
/// bytes, such as ciphertext, and those differ between the runs. If one of
/// them happens to be what a step writes there, then that run shows a shorter
/// change, or none. The instructions are compared too, so a write that only one
/// run makes is still found.
fn compare(a: &Run, b: &Run) -> Result<Vec<Difference>, String> {
    if let Some(step) = a.path.iter().zip(&b.path).position(|(a, b)| a != b) {
        let (a, b) = (a.path[step], b.path[step]);
        return Err(format!(
            "step {step} is at {a:x} in one run and at {b:x} in the other"
        ));
    }
    if a.path.len() != b.path.len() {
        return Err(format!("{} steps and {} steps", a.path.len(), b.path.len()));
    }
    let maps = |run: &Run| -> Vec<_> { run.whole.iter().map(|w| (w.step, w.regions.clone())).collect() };
    if maps(a) != maps(b) {
        return Err("they did not map and lock the same memory".to_owned());
    }

    let mut out = Vec::new();
    for (i, whole) in a.whole.iter().enumerate() {
        let end = a.whole.get(i + 1).map_or(usize::MAX, |next| next.step);
        // By step and page: the changes of both runs.
        let mut places: BTreeMap<(usize, usize), [Option<&Write>; 2]> = BTreeMap::new();
        for (which, run) in [a, b].into_iter().enumerate() {
            for write in run.writes.iter().filter(|w| (whole.step..end).contains(&w.step)) {
                places.entry((write.step, write.at / 4096)).or_default()[which] = Some(write);
            }
        }
        let mut memory = [&a.whole[i].bytes, &b.whole[i].bytes].map(Clone::clone);
        for ((step, _), writes) in places {
            let ranges = || writes.iter().flatten().map(|w| w.at..w.at + w.bytes.len());
            let place = ranges().map(|r| r.start).min().unwrap()..ranges().map(|r| r.end).max().unwrap();
            for (memory, write) in memory.iter_mut().zip(writes) {
                if let Some(write) = write {
                    memory[write.at..write.at + write.bytes.len()].copy_from_slice(&write.bytes);
                }
            }
            let after = [0, 1].map(|which| memory[which][place.clone()].to_vec());
            if after[0] != after[1] {
                out.push(Difference {
                    step,
                    address: address(&whole.regions, place.start),
                    bytes: after,
                });
            }
        }
    }
    Ok(out)
}

fn look(pieces: &HashMap<u64, &'static str>, memory: &[u8], hit: &mut dyn FnMut(&'static str)) {
    for piece in memory.windows(8) {
        if let Some(what) = pieces.get(&u64::from_ne_bytes(piece.try_into().unwrap())) {
            hit(what);
        }
    }
}

/// Runs one instruction, or a whole atomic operation. For the latter it
/// returns how often that ran again.
fn take_a_step(pid: i32) -> Option<usize> {
    let again = processor::pass_an_exclusive_sequence(pid);
    if again.is_none() {
        ptrace(libc::PTRACE_SINGLESTEP, pid, 0);
        assert_eq!(wait(pid), libc::SIGTRAP);
    }
    again
}

fn trace(operation: &str, s: &Secrets) -> Run {
    let (sealed_read, mut sealed_write) = std::io::pipe().unwrap();
    let (mut made_read, made_write) = std::io::pipe().unwrap();
    let (from, to) = (sealed_read.as_raw_fd(), made_write.as_raw_fd());
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["child", operation])
        .stdin(Stdio::piped())
        .env_clear();
    // Two things that differ from run to run by themselves: the processor's
    // number, which the kernel writes into the thread's own memory, and a
    // random number that `free` writes into a block it caches.
    command.env(
        "GLIBC_TUNABLES",
        "glibc.pthread.rseq=0:glibc.malloc.tcache_count=0",
    );
    // SAFETY: only system calls that are safe between fork and exec.
    unsafe {
        command.pre_exec(move || {
            // They stay open past the exec, which the others do not.
            libc::dup2(from, FROM_PARENT);
            libc::dup2(to, TO_PARENT);
            // The same addresses in both runs.
            libc::personality(libc::ADDR_NO_RANDOMIZE as libc::c_ulong);
            libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0);
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    let pid = child.id() as i32;
    let mut pipe = child.stdin.take().unwrap();
    pipe.write_all(&s.inner).unwrap();
    pipe.write_all(&s.transformed).unwrap();
    pipe.write_all(&s.plain).unwrap();
    sealed_write.write_all(&s.sealed).unwrap();
    sealed_write.write_all(&s.signed).unwrap();
    drop((sealed_write, made_write));

    wait(pid); // the exec
    fix_random_bytes(pid);
    ptrace(libc::PTRACE_CONT, pid, 0);
    assert_eq!(wait(pid), libc::SIGTRAP, "the first stop");
    processor::pass_the_trap(pid);

    let mut memory = Ordinary::new(pid);
    let mut start = Vec::new();
    look(&s.pieces, &memory.now, &mut |w| start.push(w));
    assert!(start.is_empty(), "in ordinary memory before it began: {start:?}");

    let mut run = Run {
        path: Vec::new(),
        sequences: 0,
        again: 0,
        whole: vec![memory.whole(0)],
        writes: Vec::new(),
        around: Vec::new(),
        found: BTreeMap::new(),
        left_in_memory: Vec::new(),
        left_in_registers: Vec::new(),
    };
    loop {
        let at = processor::next_instruction(pid);
        let code = peek(pid, at);
        if processor::is_trap(code) {
            break;
        }
        if let Some(again) = take_a_step(pid) {
            run.sequences += 1;
            run.again += again;
        }
        run.path.push(at);
        let step = run.path.len();
        assert!(step < 5_000_000, "it does not end");
        if processor::is_system_call(code) && ordinary_regions(pid) != memory.regions {
            // It mapped memory, or locked it.
            memory = Ordinary::new(pid);
            memory.before.clear();
            memory.before.resize(memory.now.len(), 0);
            look(&s.pieces, &memory.now, &mut |w| {
                run.found.entry(w).or_insert((step, step, 1));
            });
            run.whole.push(memory.whole(step));
            continue;
        }
        memory.read(pid);
        for (from, to) in memory.changes() {
            run.writes.push(Write {
                step,
                at: from,
                bytes: memory.now[from..to].to_vec(),
            });
            let around = from.saturating_sub(7)..(to + 7).min(memory.now.len());
            run.around.push(memory.now[around.clone()].to_vec());
            look(&s.pieces, &memory.now[around], &mut |what| {
                let seen = run.found.entry(what).or_insert((step, step, 0));
                seen.1 = step;
                seen.2 += 1;
            });
        }
    }
    let registers = processor::registers(pid);
    look(&s.pieces, &memory.now, &mut |w| run.left_in_memory.push(w));
    look(&s.pieces, &registers, &mut |w| run.left_in_registers.push(w));
    if operation == "write" {
        // It runs into the trap, goes on after it, and sends the file.
        ptrace(libc::PTRACE_CONT, pid, 0);
        assert_eq!(wait(pid), libc::SIGTRAP, "the last stop");
        processor::pass_the_trap(pid);
        ptrace(libc::PTRACE_CONT, pid, 0);
        let mut made = Vec::new();
        made_read.read_to_end(&mut made).unwrap();
        let pieces = pieces_of_new_file(&made, &s.transformed, &s.plain);
        for (i, around) in run.around.iter().enumerate() {
            look(&pieces, around, &mut |what| {
                run.found.entry(what).or_insert((i, i, 0)).2 += 1;
            });
        }
        look(&pieces, &memory.now, &mut |w| run.left_in_memory.push(w));
        look(&pieces, &registers, &mut |w| run.left_in_registers.push(w));
    }
    for left in [&mut run.left_in_memory, &mut run.left_in_registers] {
        left.sort_unstable();
        left.dedup();
    }
    // SAFETY: the child this function started.
    unsafe { libc::kill(pid, libc::SIGKILL) };
    let _ = child.wait();
    run
}

/// Traces one operation twice, prints what it saw, and returns whether it
/// is what it should be.
fn parent(operation: &str) -> bool {
    let (first, second) = (secrets(), secrets());
    let (a, b) = (trace(operation, &first), trace(operation, &second));
    println!(
        "== {operation}: {} steps, {} of them a whole atomic operation (ran again: {} and {}), {} kB of ordinary memory watched",
        a.path.len(),
        a.sequences,
        a.again,
        b.again,
        a.whole[0].bytes.len() / 1024
    );
    if a.found.is_empty() {
        println!("   in ordinary memory while it ran: nothing");
    }
    for (what, (from, to, times)) in &a.found {
        println!("   in ordinary memory while it ran: {what}, {times} pieces, first at instruction {from}, last written at {to}");
    }
    println!("   left in ordinary memory: {:?}", a.left_in_memory);
    println!("   left in registers:       {:?}", a.left_in_registers);

    // The hash that a call returns is in ordinary memory, and no secret. A
    // byte that was there before is not in the write, so that can start or
    // end at any byte of it.
    let hash = |s: &Secrets| {
        Sha256::new()
            .chain_update(PREFIX)
            .chain_update(&s.plain)
            .finalize()
    };
    let (hash_a, hash_b) = (hash(&first), hash(&second));
    // Whether both runs wrote the same part of their result.
    let is_part = |d: &Difference, results: [&[u8]; 2]| {
        let [starts_a, starts_b] = [0, 1].map(|which| -> Vec<usize> {
            let bytes = &d.bytes[which];
            let places = results[which].windows(bytes.len()).enumerate();
            places.filter(|(_, w)| w == bytes).map(|(at, _)| at).collect()
        });
        starts_a.iter().any(|at| starts_b.contains(at))
    };
    let same = if operation == "write" {
        // All of a new file is other ciphertext. Not even its length is the
        // same, and so the steps are not.
        println!("   writes to ordinary memory: {}, not compared", a.writes.len());
        true
    } else {
        print!("   writes to ordinary memory: {}. ", a.writes.len());
        match compare(&a, &b) {
            Err(why) => {
                println!("With another secret it goes another way: {why}");
                false
            }
            Ok(differ) => {
                // Ciphertext is no secret either. It goes to one place of the
                // value's length.
                let lowest = differ.iter().map(|d| d.address).min().unwrap_or_default();
                let is_ciphertext =
                    |d: &Difference| d.address + d.bytes[0].len() as u64 <= lowest + VALUE as u64;
                let is_result = |d: &Difference| match operation {
                    "sha256" => is_part(d, [&hash_a, &hash_b]),
                    // What is in the blocks is still encrypted.
                    "read_blocks" => is_part(d, [&first.contents, &second.contents]),
                    "seal" | "append" | "read_payload" => is_ciphertext(d),
                    _ => false,
                };
                let (results, unexplained): (Vec<_>, Vec<_>) = differ.iter().partition(|d| is_result(d));
                println!(
                    "With another secret {} differ, {} not by what it returns",
                    differ.len(),
                    unexplained.len()
                );
                let is_control = CONTROLS.contains(&operation) || operation == LEAK;
                let most = if is_control { 3 } else { usize::MAX };
                for d in results.iter().take(3).chain(unexplained.iter().take(most)) {
                    let [a, b] = &d.bytes;
                    println!("      step {}, {:x}: {a:02x?} / {b:02x?}", d.step, d.address);
                }
                unexplained.is_empty()
            }
        }
    };
    let clean = [&a, &b]
        .iter()
        .all(|run| run.found.is_empty() && run.left_in_memory.is_empty() && run.left_in_registers.is_empty());
    if CONTROLS.contains(&operation) {
        // Each has to show all that the tracer looks for in an operation.
        let shows = |what| a.found.contains_key(what);
        shows("stream key")
            && shows("cipher state")
            && shows("key stream")
            && !a.left_in_registers.is_empty()
            && !same
    } else if operation == LEAK {
        clean && !same
    } else {
        clean && same
    }
}

/// The C libraries do not agree on its type.
#[cfg(target_env = "musl")]
type Request = libc::c_int;
#[cfg(not(target_env = "musl"))]
type Request = libc::c_uint;

fn ptrace(request: Request, pid: i32, data: usize) {
    // SAFETY: requests that take no pointer.
    let r = unsafe { libc::ptrace(request, pid, 0, data) };
    assert_eq!(r, 0, "{}", std::io::Error::last_os_error());
}

fn peek(pid: i32, at: u64) -> i64 {
    // SAFETY: reads a word of the child.
    unsafe { libc::ptrace(libc::PTRACE_PEEKTEXT, pid, at as usize, 0) as isize as i64 }
}

/// Gives the child the same random bytes in both runs. The C library makes
/// its stack canary from them, and writes that to every stack.
fn fix_random_bytes(pid: i32) {
    let auxv = std::fs::read(format!("/proc/{pid}/auxv")).unwrap();
    const WORD: usize = size_of::<usize>();
    let word = |b: &[u8]| usize::from_ne_bytes(b.try_into().unwrap());
    let at = auxv
        .as_chunks::<{ 2 * WORD }>()
        .0
        .iter()
        .find(|e| word(&e[..WORD]) == libc::AT_RANDOM as usize)
        .unwrap();
    let at = word(&at[WORD..]);
    for i in 0..16 / WORD {
        // SAFETY: writes the child's 16 random bytes.
        let r = unsafe {
            libc::ptrace(
                libc::PTRACE_POKEDATA,
                pid,
                at + i * WORD,
                0x1122_3344_5566_7700u64 as usize,
            )
        };
        assert_eq!(r, 0);
    }
}

/// What differs between the processors.
mod processor {
    /// Reads one set of registers into `to`, and returns its length.
    fn get(pid: i32, set: libc::c_int, to: &mut [u8]) -> usize {
        let mut io = libc::iovec {
            iov_base: to.as_mut_ptr().cast(),
            iov_len: to.len(),
        };
        // SAFETY: the kernel writes at most `to.len()` bytes to `to`.
        let r = unsafe { libc::ptrace(libc::PTRACE_GETREGSET, pid, set, &mut io) };
        assert_eq!(r, 0, "{}", std::io::Error::last_os_error());
        io.iov_len
    }

    const NT_PRSTATUS: libc::c_int = 1;
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    const VECTOR: libc::c_int = 0x202; // NT_X86_XSTATE
    #[cfg(target_arch = "aarch64")]
    const VECTOR: libc::c_int = 2; // NT_PRFPREG

    /// The general registers, then the vector ones as the kernel has them.
    pub(super) fn registers(pid: i32) -> Vec<u8> {
        let mut out = vec![0u8; 512 + 16384];
        get(pid, NT_PRSTATUS, &mut out[..512]);
        let len = get(pid, VECTOR, &mut out[512..]);
        out.truncate(512 + len);
        out
    }

    /// Where the instruction pointer is in the general registers.
    #[cfg(target_arch = "x86_64")]
    const POINTER: usize = 16 * 8;
    #[cfg(target_arch = "aarch64")]
    const POINTER: usize = 32 * 8;
    #[cfg(target_arch = "x86")]
    const POINTER: usize = 12 * 4;

    pub(super) fn next_instruction(pid: i32) -> u64 {
        let mut out = [0u8; 512];
        get(pid, NT_PRSTATUS, &mut out);
        let pointer = &out[POINTER..POINTER + size_of::<usize>()];
        usize::from_ne_bytes(pointer.try_into().unwrap()) as u64
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    mod codes {
        pub(in super::super) fn is_trap(code: i64) -> bool {
            code & 0xff == 0xcc
        }

        pub(in super::super) fn is_system_call(code: i64) -> bool {
            // `syscall`; in 32-bit code `int 0x80` and `sysenter`.
            let codes: &[i64] = if cfg!(target_arch = "x86_64") {
                &[0x050f]
            } else {
                &[0x80cd, 0x340f]
            };
            codes.contains(&(code & 0xffff))
        }

        /// The pointer is past the trap already.
        pub(in super::super) fn pass_the_trap(_: i32) {}

        /// An atomic operation is one instruction here.
        pub(in super::super) fn pass_an_exclusive_sequence(_: i32) -> Option<usize> {
            None
        }
    }

    #[cfg(target_arch = "aarch64")]
    mod codes {
        pub(in super::super) fn is_trap(code: i64) -> bool {
            code as u32 == 0xd420_0000
        }

        pub(in super::super) fn is_system_call(code: i64) -> bool {
            code as u32 == 0xd400_0001
        }

        /// The pointer is still at the trap.
        pub(in super::super) fn pass_the_trap(pid: i32) {
            let mut registers = general(pid);
            let next = super::next_instruction(pid) + 4;
            registers[super::POINTER..super::POINTER + 8].copy_from_slice(&next.to_ne_bytes());
            set_general(pid, &mut registers);
        }

        fn general(pid: i32) -> Vec<u8> {
            let mut out = vec![0u8; 512];
            let len = super::get(pid, super::NT_PRSTATUS, &mut out);
            out.truncate(len);
            out
        }

        fn set_general(pid: i32, registers: &mut [u8]) {
            let io = libc::iovec {
                iov_base: registers.as_mut_ptr().cast(),
                iov_len: registers.len(),
            };
            // SAFETY: the kernel reads all of `registers`, and no more.
            let r = unsafe { libc::ptrace(libc::PTRACE_SETREGSET, pid, super::NT_PRSTATUS, &io) };
            assert_eq!(r, 0);
        }

        /// The longest sequence looked for.
        const LONGEST: usize = 16;
        /// A store that fails this often does not fail by chance.
        const TRIES: usize = 1000;

        /// Where a sequence that starts with the first of `code` can go on:
        /// after its exclusive store, and where it branches to before that.
        /// In instructions from the first.
        pub(in super::super) fn ways_out(code: &[u32]) -> Option<Vec<i64>> {
            // Loads and stores of one register or a pair. A pair of 32-bit
            // registers has the same bits as `casp`, which is one step.
            let is = |code: u32, what| code & 0x3fc0_0000 == what && (code >> 31 != 0 || code & 1 << 21 == 0);
            let (load, store) = (0x0840_0000, 0x0800_0000);
            if !is(*code.first()?, load) {
                return None;
            }
            let end = code.iter().position(|c| is(*c, store))? + 1;
            let signed = |bits: u32, len: u32| i64::from(((bits << (32 - len)) as i32) >> (32 - len));
            let mut out = vec![end as i64];
            for (at, code) in code.iter().enumerate().take(end) {
                let by = match code {
                    c if c & 0xff00_0010 == 0x5400_0000 || c & 0x7e00_0000 == 0x3400_0000 => signed(c >> 5, 19),
                    c if c & 0x7e00_0000 == 0x3600_0000 => signed(c >> 5, 14),
                    _ => continue,
                };
                out.push(at as i64 + by);
            }
            out.retain(|to| !(0..end as i64).contains(to));
            Some(out)
        }

        /// Runs from an exclusive load to the store that belongs to it as
        /// one step, if that is what is next. A stop in between makes the
        /// store fail, and the program tries for ever.
        ///
        /// They are few instructions with no other store, so all they write
        /// is seen after them.
        ///
        /// The store can fail even so, after an interrupt for example. It then
        /// wrote nothing, and the program tries again, in steps that the other
        /// run does not have. That depends on the processor and not on any
        /// value. So this puts the registers back and runs the sequence again
        /// until the store succeeds, and returns how often it failed. All
        /// other ways out are left as they are.
        pub(in super::super) fn pass_an_exclusive_sequence(pid: i32) -> Option<usize> {
            let from = super::next_instruction(pid);
            let at = |i: i64| from.wrapping_add_signed(4 * i);
            let code: Vec<u32> = (0..LONGEST as i64)
                .map(|i| super::super::peek(pid, at(i)) as u32)
                .collect();
            let out = ways_out(&code)?;
            let result = store_result(&code, &out);
            let mut registers = general(pid);
            for again in 0..TRIES {
                run_to(pid, from, &out);
                let failed = result.is_some_and(|register| {
                    let now = general(pid);
                    let after_the_store = super::next_instruction(pid) == from.wrapping_add_signed(4 * out[0]);
                    after_the_store && now[register * 8..][..4] != [0; 4]
                });
                if !failed {
                    return Some(again);
                }
                set_general(pid, &mut registers);
            }
            panic!("the exclusive store at {from:x} always fails");
        }

        /// The register that is not 0 after the store if it failed. There is
        /// none if the program does not keep that, or if it can also come to
        /// the place after the store without it.
        pub(in super::super) fn store_result(code: &[u32], out: &[i64]) -> Option<usize> {
            let end = *out.first()?;
            let register = (code[end as usize - 1] >> 16 & 31) as usize;
            (register != 31 && !out[1..].contains(&end)).then_some(register)
        }

        /// Runs the sequence at `from` until it is at one of its ways out.
        fn run_to(pid: i32, from: u64, out: &[i64]) {
            let at = |i: i64| from.wrapping_add_signed(4 * i);
            let poke = |to: u64, code: i64| {
                // SAFETY: writes a word of the child's code.
                assert_eq!(unsafe { libc::ptrace(libc::PTRACE_POKETEXT, pid, to, code) }, 0);
            };
            let before: Vec<i64> = out.iter().map(|i| super::super::peek(pid, at(*i))).collect();
            for i in out {
                let word = super::super::peek(pid, at(*i));
                poke(at(*i), word & !0xffff_ffff | 0xd420_0000);
            }
            super::super::ptrace(libc::PTRACE_CONT, pid, 0);
            assert_eq!(super::super::wait(pid), libc::SIGTRAP);
            // In reverse, as two words can overlap.
            for (i, word) in out.iter().zip(before).rev() {
                let now = super::super::peek(pid, at(*i));
                poke(at(*i), now & !0xffff_ffff | word & 0xffff_ffff);
            }
            let now = super::next_instruction(pid);
            assert!(out.iter().any(|i| at(*i) == now), "it went past the sequence");
        }
    }

    pub(super) use codes::{is_system_call, is_trap, pass_an_exclusive_sequence, pass_the_trap};
    #[cfg(all(test, target_arch = "aarch64"))]
    pub(super) use codes::{store_result, ways_out};
}

fn wait(pid: i32) -> i32 {
    let mut status = 0;
    // SAFETY: waits for the child this process started.
    unsafe { libc::waitpid(pid, &mut status, 0) };
    assert!(libc::WIFSTOPPED(status), "the child ended: {status:x}");
    libc::WSTOPSIG(status)
}

/// Writable memory that is not locked, as address and length.
fn ordinary_regions(pid: i32) -> Vec<(u64, usize)> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/smaps")).unwrap();
    let mut out: Vec<(u64, usize)> = Vec::new();
    let mut locked = 0;
    for line in text.lines() {
        if let Some((a, b)) = line.split(' ').next().and_then(|r| r.split_once('-')) {
            if let (Ok(a), Ok(b)) = (u64::from_str_radix(a, 16), u64::from_str_radix(b, 16)) {
                let writable = line.split(' ').nth(1).unwrap().contains('w');
                out.push((a, if writable { (b - a) as usize } else { 0 }));
                continue;
            }
        }
        if line.starts_with("VmFlags:") && line.split(' ').any(|f| f == "lo") {
            out.last_mut().unwrap().1 = 0;
            locked += 1;
        }
    }
    assert!(locked > 0, "the child locked nothing");
    out.retain(|r| r.1 > 0);
    out
}

/// How two runs are compared, on runs that are made up.
#[cfg(test)]
mod tests {
    use super::*;

    const START: u64 = 0x5000;

    /// A run that has these bytes at first, then writes each of `writes` in a
    /// step of its own, at an instruction of its own.
    fn run(old: &[u8], writes: &[(usize, &[u8])]) -> Run {
        let mut now = old.to_vec();
        let mut run = Run {
            path: Vec::new(),
            sequences: 0,
            again: 0,
            whole: vec![Whole {
                step: 0,
                regions: vec![(START, old.len())],
                bytes: old.to_vec(),
            }],
            writes: Vec::new(),
            around: Vec::new(),
            found: BTreeMap::new(),
            left_in_memory: Vec::new(),
            left_in_registers: Vec::new(),
        };
        for (i, (at, bytes)) in writes.iter().enumerate() {
            run.path.push(i as u64);
            let mut memory = Ordinary {
                regions: Vec::new(),
                before: now.clone(),
                now,
            };
            memory.now[*at..*at + bytes.len()].copy_from_slice(bytes);
            for (from, to) in memory.changes() {
                run.writes.push(Write {
                    step: i + 1,
                    at: from,
                    bytes: memory.now[from..to].to_vec(),
                });
            }
            now = memory.now;
        }
        run
    }

    fn differences(a: &Run, b: &Run) -> Vec<(usize, u64)> {
        let differ = compare(a, b).unwrap();
        differ.iter().map(|d| (d.step, d.address - START)).collect()
    }

    #[test]
    fn old_bytes_that_differ_are_no_difference() {
        // In the second, the last byte of the first write is there already,
        // then both bytes of the second one.
        let writes: [(usize, &[u8]); 3] = [(0, &[12, 0, 0, 7]), (4, &[8, 9]), (0, &[1])];
        let a = run(&[1, 2, 3, 4, 5, 6], &writes);
        let b = run(&[1, 2, 3, 7, 8, 9], &writes);
        assert_eq!((a.writes.len(), b.writes.len()), (3, 2));
        assert_eq!(a.writes[0].bytes.len(), 4);
        assert_eq!(b.writes[0].bytes.len(), 3);
        assert_eq!(differences(&a, &b), []);
        assert_eq!(differences(&b, &a), []);
    }

    #[test]
    fn a_byte_that_differs_is_found_and_has_its_place() {
        let a = run(&[0; 16], &[(1, &[1, 2]), (8, &[5, 6, 7]), (3, &[1])]);
        let b = run(&[0; 16], &[(1, &[1, 2]), (8, &[5, 9, 7]), (3, &[1])]);
        let differ = compare(&a, &b).unwrap();
        let bytes = [vec![5, 6, 7], vec![5, 9, 7]];
        let (step, address) = (2, START + 8);
        assert_eq!(differ, [Difference { step, address, bytes }]);
    }

    #[test]
    fn one_run_that_happens_to_write_what_was_there_is_found() {
        // Only the first shows a change, as the second writes a 3 over a 3.
        let a = run(&[3; 4], &[(1, &[4])]);
        let b = run(&[3; 4], &[(1, &[3])]);
        assert_eq!(b.writes.len(), 0);
        assert_eq!(differences(&a, &b), [(1, 1)]);
        assert_eq!(differences(&b, &a), [(1, 1)]);

        // Both show one, but the first or last byte of it only in one run.
        let a = run(&[3; 4], &[(0, &[3, 1]), (2, &[1, 3])]);
        let b = run(&[3; 4], &[(0, &[4, 1]), (2, &[1, 4])]);
        assert_eq!(differences(&a, &b), [(1, 0), (2, 2)]);
        assert_eq!(differences(&b, &a), [(1, 0), (2, 2)]);
    }

    #[test]
    fn a_byte_between_two_that_changed_counts() {
        // Each run may have written it as it was.
        let a = run(&[0, 7, 0, 0], &[(0, &[1, 7, 1])]);
        let b = run(&[0, 8, 0, 0], &[(0, &[1, 8, 1])]);
        assert_eq!(differences(&a, &b), [(1, 0)]);
        // The first byte is outside what either changed.
        let a = run(&[7, 0, 0, 0], &[(1, &[1])]);
        let b = run(&[8, 0, 0, 0], &[(1, &[1])]);
        assert_eq!(differences(&a, &b), []);
    }

    #[test]
    fn a_write_that_only_one_run_makes_is_found() {
        let writes: [(usize, &[u8]); 2] = [(0, &[1]), (1, &[2])];
        let a = run(&[0; 4], &writes);
        assert!(compare(&a, &run(&[0; 4], &writes[..1])).is_err());

        // Over an old byte that hides it, in as many steps: the instruction
        // is another one.
        let mut b = run(&[0, 2, 0, 0], &writes[..1]);
        b.path.push(77);
        assert!(compare(&a, &b).is_err());
        b.path[1] = a.path[1];
        assert_eq!(differences(&a, &b), []);
    }

    #[test]
    fn other_memory_is_found() {
        let mut a = run(&[0; 4], &[(0, &[1]), (1, &[2])]);
        let mut b = run(&[0; 4], &[(0, &[1]), (1, &[2])]);
        let whole = |last| Whole {
            step: 1,
            regions: vec![(START, 4), (START * 2, 4)],
            bytes: vec![1, 0, 0, 0, 0, 0, 0, last],
        };
        a.whole.push(whole(0));
        assert!(compare(&a, &b).is_err());
        b.whole.push(whole(9));
        assert_eq!(differences(&a, &b), []);
        // What is written after that is in the new memory.
        for (run, byte) in [(&mut a, 5), (&mut b, 6)] {
            run.path.push(2);
            run.writes.push(Write {
                step: 3,
                at: 5,
                bytes: vec![byte],
            });
        }
        let differ = compare(&a, &b).unwrap();
        assert_eq!((differ.len(), differ[0].address), (1, START * 2 + 1));
    }

    /// What the operation below works on. An exclusive load can watch as much
    /// as 2 kB around its address, so the two are further apart.
    #[cfg(target_arch = "aarch64")]
    #[repr(C, align(4096))]
    struct Cell {
        value: AtomicU32,
        gap: [u8; 4096],
        fail: AtomicU32,
    }

    /// Puts 2 in place of a 1, between two traps. If `fail` is set, it clears
    /// it, and makes the first store fail.
    #[cfg(target_arch = "aarch64")]
    #[inline(never)]
    fn replace(cell: &Cell) {
        // SAFETY: loads and stores in `cell` only, and leaves the stack alone.
        unsafe {
            std::arch::asm!(
                "brk #0",
                "2: ldaxr {found:w}, [{value}]",
                "cmp {found:w}, #1",
                "b.ne 4f",
                "ldr {t:w}, [{fail}]",
                "cbz {t:w}, 3f",
                "str wzr, [{fail}]",
                "clrex",
                "3: stxr {t:w}, {new:w}, [{value}]",
                "cbnz {t:w}, 2b",
                "4: brk #0",
                value = in(reg) cell.value.as_ptr(),
                fail = in(reg) cell.fail.as_ptr(),
                new = in(reg) 2,
                found = out(reg) _,
                t = out(reg) _,
                options(nostack),
            );
        }
    }

    /// Traces that, and returns the run and what the value is after it.
    #[cfg(target_arch = "aarch64")]
    fn trace_replace(value: u32, fail: bool) -> (Run, u32) {
        let cell = Cell {
            value: AtomicU32::new(value),
            gap: [0; 4096],
            fail: AtomicU32::new(fail.into()),
        };
        black_box(&cell.gap);
        // SAFETY: the child only makes a system call, does the work and ends.
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            // SAFETY: as above.
            unsafe { libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) };
            replace(&cell);
            // SAFETY: runs nothing of the parent's at the end.
            unsafe { libc::_exit(0) };
        }
        assert_eq!(wait(pid), libc::SIGTRAP);
        processor::pass_the_trap(pid);
        let mut run = run(&[], &[]);
        loop {
            let at = processor::next_instruction(pid);
            if processor::is_trap(peek(pid, at)) {
                break;
            }
            if let Some(again) = take_a_step(pid) {
                run.sequences += 1;
                run.again += again;
            }
            run.path.push(at);
            assert!(run.path.len() < 100, "it does not end");
        }
        let value = peek(pid, cell.value.as_ptr() as u64) as u32;
        // SAFETY: the child this function started, which nobody waited for.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, std::ptr::null_mut(), 0);
        }
        (run, value)
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn a_store_that_fails_by_chance_is_no_other_way() {
        let (a, value_a) = trace_replace(1, false);
        let (b, value_b) = trace_replace(1, true);
        assert_eq!(compare(&a, &b), Ok(vec![]));
        assert_eq!((a.path.len(), a.sequences, b.sequences), (2, 1, 1));
        assert_eq!((value_a, value_b), (2, 2));
        // The store of the first run can fail by itself, so that is not
        // checked.
        assert!(b.again > 0);
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn an_atomic_operation_that_finds_another_value_is_another_way() {
        let (a, _) = trace_replace(1, false);
        let (b, value) = trace_replace(5, false);
        assert_eq!((b.again, value), (0, 5));
        assert!(compare(&a, &b).is_err());
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn a_store_that_may_not_have_run_has_no_result() {
        use processor::{store_result, ways_out};
        let result = |code: &[u32]| store_result(code, &ways_out(code).unwrap());
        // ldaxr w0, [x2]; cmp w0, w16; b.ne; stxr w17, w1, [x2]; cbnz w17
        let mut code = [0x885f_fc40, 0x6b10_001f, 0x5400_0061, 0x8811_7c41, 0x35ff_ff91];
        assert_eq!(ways_out(&code), Some(vec![4, 5]));
        assert_eq!(result(&code), Some(17));
        // The branch goes to the instruction after the store.
        code[2] = 0x5400_0041;
        assert_eq!(result(&code), None);
        // The result goes to `wzr`.
        code[2] = 0x5400_0061;
        code[3] = 0x881f_7c41;
        assert_eq!(result(&code), None);
    }
}
