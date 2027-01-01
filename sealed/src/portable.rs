//! For targets where the full protection cannot be had, and for a call that
//! was refused it. WebAssembly has no locked memory, no guard pages and no way
//! to change stacks.
//!
//! Work runs on the ordinary stack, and what it leaves there is wiped. What
//! the compiler or the engine keeps elsewhere is out of reach.

use shrouded::Policy;

use crate::{Error, Failed, SIZE};

pub(crate) const PROTECTION: crate::Protection = crate::Protection::EncryptedOnly;

/// How this crate gets memory for a secret: locked if the system does that,
/// and always wiped when it is dropped.
pub(crate) const MEMORY: Policy = Policy::BestEffort;

/// There is nothing to give back.
pub(crate) fn make_room() -> bool {
    false
}

/// Runs `work`, then wipes the part of the stack below the caller. `work`
/// returns one byte, so that nothing else comes back with it.
pub(crate) fn run_and_wipe(work: impl FnOnce() -> Result<(), Failed>) -> Result<(), Error> {
    // On drop, so after a panic too.
    let _wipe = Wipe;
    Ok(run(work)?)
}

/// Not inlined, so that its locals are below the caller's.
#[inline(never)]
fn run(work: impl FnOnce() -> Result<(), Failed>) -> Result<(), Failed> {
    work()
}

struct Wipe;

impl Drop for Wipe {
    /// Not inlined, so that `zeros` is where the locals of [`run`] were.
    #[inline(never)]
    fn drop(&mut self) {
        let zeros = [0u8; SIZE];
        std::hint::black_box(&zeros);
    }
}

/// Looks at all of WebAssembly's memory: the heap, the statics and the part
/// of the stack that has an address. The engine keeps other locals outside
/// it, where nothing here can look.
#[cfg(all(test, target_arch = "wasm32"))]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;
    use crate::value::fill_random;
    use crate::{Cipher, SealedValue, StreamKey, StreamWriter};
    use chacha20::cipher::{KeyIvInit, StreamCipher};
    use sha2::{Digest, Sha512};
    use shrouded::{Expose, ExposeMut, ShroudedBytes};
    use std::sync::Arc;
    use wasm_bindgen_test::wasm_bindgen_test as test;

    const VALUE: usize = 40;
    /// The list of what to look for must not be what is found.
    const MASK: u64 = 0x9e37_79b9_7f4a_7c15;

    #[derive(Default)]
    struct Pieces(Vec<(u64, &'static str)>);

    impl Pieces {
        /// Call it in `run_and_wipe`.
        fn add(&mut self, secret: &[u8], what: &'static str) {
            let piece = |p: &[u8]| u64::from_le_bytes(p.try_into().unwrap()) ^ MASK;
            self.0.extend(secret.windows(8).map(|p| (piece(p), what)));
        }

        /// What is anywhere in memory, without repeats.
        fn found(&self) -> Vec<&'static str> {
            let mut out = Vec::with_capacity(8);
            let end = core::arch::wasm32::memory_size(0) * (64 << 10);
            let look = || {
                for at in 1024..end - 8 {
                    // SAFETY: below the end of the memory.
                    let piece = unsafe { std::ptr::read_volatile(at as *const [u8; 8]) };
                    let masked = u64::from_le_bytes(piece) ^ MASK;
                    if let Some((_, what)) = self.0.iter().find(|(m, _)| *m == masked) {
                        if !out.contains(what) {
                            out.push(what);
                        }
                    }
                }
                Ok(())
            };
            run_and_wipe(look).unwrap();
            out.sort_unstable();
            out
        }
    }

    #[test]
    fn what_is_wiped_is_nowhere_in_memory() {
        let new = |len| ShroudedBytes::new_with_policy(len, MEMORY, |_| {}).unwrap();
        let (mut inner, mut plain) = (new(64), new(VALUE));
        let mut sealed = vec![0u8; VALUE];
        let mut pieces = Pieces::default();
        let make = || {
            fill_random(b"a test's inner key", inner.expose_mut())?;
            fill_random(b"a test's plaintext", plain.expose_mut())?;
            let hash = Sha512::digest(inner.expose());
            let mut stream = [0u8; VALUE];
            chacha20::ChaCha20::new_from_slices(&hash[..32], &hash[32..44])
                .unwrap()
                .apply_keystream(&mut stream);
            for ((to, a), b) in sealed.iter_mut().zip(&stream).zip(plain.expose()) {
                *to = a ^ b;
            }
            pieces.add(inner.expose(), "inner key");
            pieces.add(&hash, "stream key");
            pieces.add(&stream, "key stream");
            pieces.add(plain.expose(), "plaintext");
            Ok(())
        };
        run_and_wipe(make).unwrap();
        assert_eq!(pieces.found(), ["inner key", "plaintext"], "at the start");

        let key = Arc::new(StreamKey::new(Cipher::ChaCha20, inner.expose()).unwrap());
        let new = SealedValue::seal(plain.expose()).unwrap();
        drop((inner, plain));
        // The key that opens the values has to be there.
        let only_the_key = |when| assert_eq!(pieces.found(), ["stream key"], "{when}");
        only_the_key("after seal");
        let value = SealedValue::from_file(&key, 0, sealed);
        let revealed = value.reveal().unwrap();
        assert_eq!(pieces.found(), ["plaintext", "stream key"], "a revealed value");
        drop(revealed);
        only_the_key("after reveal");
        let _ = value.reveal_text();
        only_the_key("after reveal_text");
        assert!(value.is_same(&new).unwrap());
        only_the_key("after is_same");
        value.sha256(b"prefix").unwrap();
        only_the_key("after sha256");
        let mut writer = StreamWriter::new(Cipher::ChaCha20).unwrap();
        writer.append(&value).unwrap();
        only_the_key("after append");

        // The same work without the wiping.
        let mut hash = [0u8; 32];
        run(|| {
            let mut plain = [0u8; VALUE];
            plain.copy_from_slice(value.reveal().map_err(|_| Failed::Random)?.expose());
            hash.copy_from_slice(&Sha512::digest(std::hint::black_box(&plain))[..32]);
            Ok(())
        })
        .unwrap();
        std::hint::black_box(&hash);
        assert!(pieces.found().contains(&"plaintext"), "the scan sees too little");
        run_and_wipe(|| Ok(())).unwrap();

        drop((key, value, new, writer));
        assert_eq!(pieces.found(), [""; 0], "after all is dropped");
    }
}
