//! The tracer itself.

use std::collections::{BTreeMap, HashMap};
use std::hint::black_box;
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::Arc;

use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use sealed_values::{Cipher, SealedValue, StreamKey, StreamWriter};
use sha2::{Digest, Sha256, Sha512};
use shrouded::{ExposeMut, ShroudedBytes};

const VALUE: usize = 40;
const PREFIX: &[u8] = b"prefix";
const AT: u64 = 1000;
const ALL: [&str; 9] = [
    "ordinary",
    "scrubbed",
    "reveal",
    "reveal_text",
    "file_key",
    "seal",
    "append",
    "is_same",
    "sha256",
];
/// The same work without this crate, to see that the tracer finds it.
const CONTROLS: [&str; 2] = ["ordinary", "scrubbed"];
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
    let mut secrets = ShroudedBytes::new_with(64 + VALUE, |to| {
        std::io::stdin().lock().get_mut_locked(to);
    })
    .unwrap();
    let (inner, plain) = secrets.expose_mut().split_at_mut(64);
    let mut sealed = [0u8; VALUE];
    std::fs::File::open("/proc/self/fd/19")
        .unwrap()
        .read_exact(&mut sealed)
        .unwrap();

    // Everything an operation makes only once is made before.
    let new_key = |inner: &[u8]| StreamKey::new(Cipher::ChaCha20, inner).unwrap();
    let value = SealedValue::from_file(&Arc::new(new_key(inner)), AT, sealed.to_vec());
    let other = value.clone();
    let mut out = ShroudedBytes::new_with(VALUE, |_| {}).unwrap();
    let keep = SealedValue::seal(b"warm").unwrap();
    let mut writer = StreamWriter::new(Cipher::ChaCha20).unwrap();
    drop(writer.append(&keep).unwrap());
    keep.reveal_text().unwrap();
    keep.is_same(&keep).unwrap();
    keep.sha256(b"").unwrap();
    out.expose_mut().copy_from_slice(&sealed);

    stop();
    match operation {
        "ordinary" => {
            black_box(ordinary(inner, &sealed));
        }
        "scrubbed" => {
            on_this_stack(inner, out.expose_mut());
            scrub();
        }
        "reveal" => drop(black_box(value.reveal().unwrap())),
        "reveal_text" => drop(black_box(value.reveal_text().unwrap())),
        "file_key" => drop(black_box(new_key(inner))),
        "seal" => drop(black_box(SealedValue::seal(plain).unwrap())),
        "append" => drop(black_box(writer.append(&value).unwrap())),
        "is_same" => {
            black_box(value.is_same(&other).unwrap());
        }
        "sha256" => {
            black_box(value.sha256(PREFIX).unwrap());
        }
        other => panic!("{other}"),
    }
    stop();
    drop((keep, value, other, writer));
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
    plain: Vec<u8>,
    sealed: Vec<u8>,
    /// Each 8-byte piece to look for, and what it is a piece of.
    pieces: HashMap<u64, &'static str>,
}

fn secrets() -> Secrets {
    let mut inner = vec![0u8; 64];
    getrandom::fill(&mut inner).unwrap();
    // Text, as an operation asks for that.
    let mut plain = vec![0u8; VALUE];
    getrandom::fill(&mut plain).unwrap();
    plain.iter_mut().for_each(|b| *b = b'0' + *b % 64);
    let hash = Sha512::digest(&inner);
    let mut cipher = chacha20::ChaCha20::new_from_slices(&hash[..32], &hash[32..44]).unwrap();
    let mut sealed = plain.clone();
    cipher.seek(AT);
    cipher.apply_keystream(&mut sealed);

    let mut pieces = HashMap::new();
    let mut add = |bytes: &[u8], what| {
        for piece in bytes.windows(8) {
            pieces.insert(u64::from_ne_bytes(piece.try_into().unwrap()), what);
        }
    };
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
        inner,
        plain,
        sealed,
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
    steps: usize,
    /// How many of those were a whole atomic operation, on ARM.
    sequences: usize,
    /// Every change to ordinary memory: the address and the bytes.
    writes: Vec<(u64, Vec<u8>)>,
    /// What was found, with the first and last step it was there.
    found: BTreeMap<&'static str, (usize, usize, usize)>,
    left_in_memory: Vec<&'static str>,
    left_in_registers: Vec<&'static str>,
    ordinary: usize,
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

    fn address(&self, mut offset: usize) -> u64 {
        for r in &self.regions {
            if offset < r.1 {
                return r.0 + offset as u64;
            }
            offset -= r.1;
        }
        unreachable!()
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

fn look(pieces: &HashMap<u64, &'static str>, memory: &[u8], hit: &mut dyn FnMut(&'static str)) {
    for piece in memory.windows(8) {
        if let Some(what) = pieces.get(&u64::from_ne_bytes(piece.try_into().unwrap())) {
            hit(what);
        }
    }
}

fn trace(operation: &str, s: &Secrets) -> Run {
    use std::os::fd::AsRawFd;
    let (sealed_read, mut sealed_write) = std::io::pipe().unwrap();
    let from = sealed_read.as_raw_fd();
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
            libc::dup2(from, 19);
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
    pipe.write_all(&s.plain).unwrap();
    sealed_write.write_all(&s.sealed).unwrap();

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
        steps: 0,
        sequences: 0,
        writes: Vec::new(),
        found: BTreeMap::new(),
        left_in_memory: Vec::new(),
        left_in_registers: Vec::new(),
        ordinary: memory.now.len(),
    };
    loop {
        let code = peek(pid, processor::next_instruction(pid));
        if processor::is_trap(code) {
            break;
        }
        if processor::pass_an_exclusive_sequence(pid) {
            run.sequences += 1;
        } else {
            ptrace(libc::PTRACE_SINGLESTEP, pid, 0);
            assert_eq!(wait(pid), libc::SIGTRAP);
        }
        run.steps += 1;
        assert!(run.steps < 5_000_000, "it does not end");
        if processor::is_system_call(code) && ordinary_regions(pid) != memory.regions {
            // It mapped memory, or locked it.
            memory = Ordinary::new(pid);
            memory.before.clear();
            memory.before.resize(memory.now.len(), 0);
            look(&s.pieces, &memory.now, &mut |w| {
                run.found.entry(w).or_insert((run.steps, run.steps, 1));
            });
            continue;
        }
        memory.read(pid);
        for (from, to) in memory.changes() {
            run.writes
                .push((memory.address(from), memory.now[from..to].to_vec()));
            let around = from.saturating_sub(7)..(to + 7).min(memory.now.len());
            look(&s.pieces, &memory.now[around], &mut |what| {
                let seen = run.found.entry(what).or_insert((run.steps, run.steps, 0));
                seen.1 = run.steps;
                seen.2 += 1;
            });
        }
    }
    look(&s.pieces, &memory.now, &mut |w| run.left_in_memory.push(w));
    look(&s.pieces, &processor::registers(pid), &mut |w| {
        run.left_in_registers.push(w)
    });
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
        "== {operation}: {} steps, {} of them a whole atomic operation, {} kB of ordinary memory watched",
        a.steps,
        a.sequences,
        a.ordinary / 1024
    );
    if a.found.is_empty() {
        println!("   in ordinary memory while it ran: nothing");
    }
    for (what, (from, to, times)) in &a.found {
        println!("   in ordinary memory while it ran: {what}, {times} pieces, first at instruction {from}, last written at {to}");
    }
    println!("   left in ordinary memory: {:?}", a.left_in_memory);
    println!("   left in registers:       {:?}", a.left_in_registers);

    let differ: Vec<_> = a.writes.iter().zip(&b.writes).filter(|(a, b)| a != b).collect();
    // The hash that a call returns is in ordinary memory, and no secret. A
    // byte that was there before is not in the write, so the two can start
    // or end at another byte of it.
    let hash = |s: &Secrets| {
        Sha256::new()
            .chain_update(PREFIX)
            .chain_update(&s.plain)
            .finalize()
    };
    let (hash_a, hash_b) = (hash(&first), hash(&second));
    // Where the hash would start, for each place in it the write can be.
    let starts = |write: &(u64, Vec<u8>), hash: &[u8]| -> Vec<u64> {
        let places = hash.windows(write.1.len()).enumerate();
        places
            .filter(|(_, w)| *w == write.1)
            .map(|(at, _)| write.0 - at as u64)
            .collect()
    };
    // So is ciphertext, which goes to one place of the value's length.
    let lowest = differ.iter().map(|(a, b)| a.0.min(b.0)).min().unwrap_or_default();
    let is_ciphertext = |write: &(u64, Vec<u8>)| write.0 + write.1.len() as u64 <= lowest + VALUE as u64;
    let unexplained = differ
        .iter()
        .filter(|(a, b)| !match operation {
            "sha256" => {
                let starts_b = starts(b, &hash_b);
                starts(a, &hash_a).iter().any(|at| starts_b.contains(at))
            }
            "seal" | "append" => is_ciphertext(a) && is_ciphertext(b),
            _ => false,
        })
        .count();
    let same = a.writes.len() == b.writes.len() && unexplained == 0;
    println!(
        "   writes to ordinary memory: {}. With another secret: {}, of which {} differ, {} not by what it returns",
        a.writes.len(),
        b.writes.len(),
        differ.len(),
        unexplained
    );
    for (x, y) in differ.iter().take(3) {
        println!(
            "      {:x}: {:02x?} / {:02x?}",
            x.0,
            &x.1[..x.1.len().min(16)],
            &y.1[..y.1.len().min(16)]
        );
    }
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
        pub(in super::super) fn pass_an_exclusive_sequence(_: i32) -> bool {
            false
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
            let mut out = [0u8; 512];
            let len = super::get(pid, super::NT_PRSTATUS, &mut out);
            let next = super::next_instruction(pid) + 4;
            out[super::POINTER..super::POINTER + 8].copy_from_slice(&next.to_ne_bytes());
            let io = libc::iovec {
                iov_base: out.as_mut_ptr().cast(),
                iov_len: len,
            };
            // SAFETY: the kernel reads `len` bytes of `out`.
            let r = unsafe { libc::ptrace(libc::PTRACE_SETREGSET, pid, super::NT_PRSTATUS, &io) };
            assert_eq!(r, 0);
        }

        /// The longest sequence looked for.
        const LONGEST: usize = 16;

        /// Where a sequence that starts with the first of `code` can go on:
        /// after its exclusive store, and where it branches to before that.
        /// In instructions from the first.
        fn ways_out(code: &[u32]) -> Option<Vec<i64>> {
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
        pub(in super::super) fn pass_an_exclusive_sequence(pid: i32) -> bool {
            let from = super::next_instruction(pid);
            let at = |i: i64| from.wrapping_add_signed(4 * i);
            let code: Vec<u32> = (0..LONGEST as i64)
                .map(|i| super::super::peek(pid, at(i)) as u32)
                .collect();
            let Some(out) = ways_out(&code) else {
                return false;
            };
            let poke = |to: u64, code: i64| {
                // SAFETY: writes a word of the child's code.
                assert_eq!(unsafe { libc::ptrace(libc::PTRACE_POKETEXT, pid, to, code) }, 0);
            };
            let before: Vec<i64> = out.iter().map(|i| super::super::peek(pid, at(*i))).collect();
            for i in &out {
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
            true
        }
    }

    pub(super) use codes::{is_system_call, is_trap, pass_an_exclusive_sequence, pass_the_trap};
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
