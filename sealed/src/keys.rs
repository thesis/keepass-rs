//! The keys of one KDBX4 file, and the checks they make.

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256, Sha512};
use shrouded::{Expose, ExposeMut, ShroudedArray};

use crate::backend::run_and_wipe;
use crate::kept::Kept;
use crate::value::copy;
use crate::{secret_memory, Error, Failed};

/// The most of a file that is worked on without a break. Between two pieces
/// the caller can stop the work. A test without optimization takes long for
/// that much, so it has less.
pub(crate) const STEP: usize = if cfg!(all(test, debug_assertions)) {
    1 << 16
} else {
    1 << 20
};

/// The keys of one KDBX4 file, in locked memory: the one its contents are
/// encrypted with, and the one its MACs are made with.
pub struct FileKeys {
    /// The 32 bytes of the first, then the 64 of the second.
    secret: ShroudedArray<96>,
}

impl FileKeys {
    /// The keys of a file, from the seed in its header and the key that its
    /// key derivation function gives. The latter is secret: pass it from
    /// locked memory.
    pub fn new(seed: &[u8], transformed: &[u8; 32]) -> Result<Self, Error> {
        let mut secret = secret_memory(ShroudedArray::<96>::new_with_policy)?;
        let (outer, mac) = secret.expose_mut().split_at_mut(32);
        run_and_wipe(|| {
            let hash = Sha256::new().chain_update(seed);
            copy(outer, &hash.chain_update(transformed).finalize());
            let hash = Sha512::new().chain_update(seed);
            copy(mac, &hash.chain_update(transformed).chain_update([1]).finalize());
            Ok(())
        })?;
        Ok(Self { secret })
    }

    #[cfg(all(test, not(miri), any(target_os = "linux", target_os = "macos", windows)))]
    pub(crate) fn secret(&self) -> &[u8] {
        self.secret.expose()
    }

    /// The key for the contents. Use it in [`run_and_wipe`] only.
    pub(crate) fn outer(&self) -> &[u8] {
        self.secret.expose().split_at(32).0
    }

    /// The start of a MAC under the key of one block. Call it in
    /// [`run_and_wipe`] only.
    #[inline(never)]
    pub(crate) fn mac(&self, block: u64) -> Result<Hmac<Sha256>, Failed> {
        let key = Sha512::new()
            .chain_update(block.to_le_bytes())
            .chain_update(self.secret.expose().split_at(32).1)
            .finalize();
        // It takes a key of any length.
        <Hmac<Sha256> as KeyInit>::new_from_slice(&key).map_err(|_| Failed::Random)
    }

    /// Whether `mac` is the MAC of the file's header. It is so only under the
    /// right keys, so this is what finds a wrong password.
    pub fn check_header(&self, header: &[u8], mac: &[u8]) -> Result<bool, Error> {
        let mut good = false;
        run_and_wipe(|| {
            good = self.mac(u64::MAX)?.chain_update(header).verify_slice(mac).is_ok();
            Ok(())
        })?;
        Ok(good)
    }

    /// Checks the blocks that a file's contents are in, and joins what is in
    /// them. It is still encrypted.
    ///
    /// `go_on` is asked before each megabyte. When it says no, this ends with
    /// [`Error::Cancelled`].
    pub fn read_blocks(&self, mut stream: &[u8], go_on: &dyn Fn() -> bool) -> Result<Vec<u8>, Error> {
        // What is in the blocks is shorter than the stream, so this never
        // grows.
        let mut out = Vec::with_capacity(stream.len());
        let mut state = Kept::new(None)?;
        for index in 0.. {
            if stream.is_empty() {
                break;
            }
            let (mac, rest) = stream.split_at_checked(32).ok_or(Error::Truncated)?;
            let (size, rest) = rest.split_first_chunk().ok_or(Error::Truncated)?;
            let len = usize::try_from(u32::from_le_bytes(*size)).map_err(|_| Error::Truncated)?;
            let (block, rest) = rest.split_at_checked(len).ok_or(Error::Truncated)?;
            stream = rest;

            let mut good = false;
            let mut left = block;
            let mut first = true;
            while first || !left.is_empty() {
                if !go_on() {
                    return Err(Error::Cancelled);
                }
                let (piece, rest) = left.split_at(left.len().min(STEP));
                left = rest;
                let state: &mut Option<Hmac<Sha256>> = state.get();
                run_and_wipe(|| {
                    if first {
                        *state = Some(
                            self.mac(index)?
                                .chain_update(index.to_le_bytes())
                                .chain_update(size),
                        );
                    }
                    if let Some(state) = state {
                        state.update(piece);
                    }
                    if left.is_empty() {
                        good = state.take().is_some_and(|s| s.verify_slice(mac).is_ok());
                    }
                    Ok(())
                })?;
                first = false;
                out.extend_from_slice(piece);
            }
            if !good {
                return Err(Error::BlockMac(index));
            }
            if block.is_empty() {
                break;
            }
        }
        Ok(out)
    }
}

impl std::fmt::Debug for FileKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FileKeys([REDACTED])")
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
// Miri runs few of these tests, and the others are all that uses some items.
#[cfg_attr(miri, allow(unused_imports, dead_code))]
pub(crate) mod tests {
    use super::*;
    use std::cell::Cell;
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    pub(crate) const SEED: &[u8] = b"a seed";
    pub(crate) const TRANSFORMED: &[u8; 32] = b"the key that a KDF made of a pwd";

    /// A MAC the plain way.
    fn mac(block: u64, parts: &[&[u8]]) -> Vec<u8> {
        let all = Sha512::digest([SEED, TRANSFORMED, &[1]].concat());
        let key = Sha512::digest([&block.to_le_bytes(), &all[..]].concat());
        let mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&key).unwrap();
        parts
            .iter()
            .fold(mac, |mac, part| mac.chain_update(part))
            .finalize()
            .into_bytes()
            .to_vec()
    }

    /// Blocks of these lengths, made the plain way, and what is in them.
    pub(crate) fn blocks(lengths: &[usize]) -> (Vec<u8>, Vec<u8>) {
        let (mut stream, mut all) = (Vec::new(), Vec::new());
        for (i, &len) in (0u64..).zip(lengths) {
            let block: Vec<u8> = (0..len).map(|n| (n * 7 + i as usize) as u8).collect();
            let size = (len as u32).to_le_bytes();
            stream.extend(mac(i, &[&i.to_le_bytes(), &size, &block]));
            stream.extend(size);
            stream.extend(&block);
            all.extend(block);
        }
        (stream, all)
    }

    #[test]
    fn the_keys_are_those_of_the_format() {
        let keys = FileKeys::new(SEED, TRANSFORMED).unwrap();
        assert!(keys.outer() == &Sha256::digest([SEED, TRANSFORMED].concat())[..]);
        let good = mac(u64::MAX, &[b"header"]);
        assert!(keys.check_header(b"header", &good).unwrap());
        assert!(!keys.check_header(b"headex", &good).unwrap());
        assert!(!keys.check_header(b"header", &good[1..]).unwrap());
        let other = FileKeys::new(b"b seed", TRANSFORMED).unwrap();
        assert!(!other.check_header(b"header", &good).unwrap());
        assert_eq!(format!("{keys:?}"), "FileKeys([REDACTED])");
    }

    #[test]
    fn blocks_are_joined() {
        let keys = FileKeys::new(SEED, TRANSFORMED).unwrap();
        let long = if cfg!(miri) { 300 } else { 2 * STEP + 5 };
        // With an empty block at the end, and without.
        for lengths in [&[][..], &[0], &[5, 1, 0], &[5, 1], &[long, STEP.min(long), 3, 0]] {
            let (stream, all) = blocks(lengths);
            assert!(keys.read_blocks(&stream, &|| true).unwrap() == all, "{lengths:?}");
        }
        // Nothing after the empty block counts.
        let (mut stream, all) = blocks(&[5, 0]);
        stream.extend(b"more");
        assert_eq!(keys.read_blocks(&stream, &|| true).unwrap(), all);
    }

    #[test]
    fn a_changed_block_is_an_error() {
        let keys = FileKeys::new(SEED, TRANSFORMED).unwrap();
        let (stream, _) = blocks(&[5, 7, 0]);
        for at in 0..stream.len() {
            if cfg!(miri) && at % 40 != 0 {
                continue;
            }
            let mut stream = stream.clone();
            stream[at] ^= 1;
            let result = keys.read_blocks(&stream, &|| true);
            // A length that is changed can also reach past the end.
            assert!(
                matches!(result, Err(Error::BlockMac(_) | Error::Truncated)),
                "{at}"
            );
        }
        let (stream, _) = blocks(&[5, 7]);
        for len in 0..stream.len() {
            // It may end after a whole block.
            let good = len == 0 || len == 32 + 4 + 5;
            assert_eq!(keys.read_blocks(&stream[..len], &|| true).is_ok(), good, "{len}");
        }
        // The blocks in another order.
        let first = 32 + 4 + 5;
        let swapped = [&stream[first..], &stream[..first]].concat();
        assert!(matches!(
            keys.read_blocks(&swapped, &|| true),
            Err(Error::BlockMac(0))
        ));
    }

    #[test]
    #[cfg(not(miri))]
    fn blocks_can_be_stopped_at_each_step() {
        let keys = FileKeys::new(SEED, TRANSFORMED).unwrap();
        let (stream, _) = blocks(&[2 * STEP + 1, 5, 0]);
        let asked = Cell::new(0);
        let stop_at = |at| {
            asked.set(0);
            let go_on = || {
                asked.set(asked.get() + 1);
                asked.get() < at
            };
            keys.read_blocks(&stream, &go_on)
        };
        for at in 1..=5 {
            assert!(matches!(stop_at(at), Err(Error::Cancelled)), "{at}");
            assert_eq!(asked.get(), at);
        }
        stop_at(6).unwrap();
        assert_eq!(asked.get(), 5);
    }
}
