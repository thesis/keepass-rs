//! Takes a KDBX4 file apart and puts it together again, with none of the crate's own code for that.
#![allow(dead_code, clippy::unwrap_used, clippy::indexing_slicing)]

use std::{collections::HashMap, convert::TryInto, io::Read};

use chacha20::ChaCha20;
use cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, KeyInit, Mac};
use keepass::{config::CompressionConfig, TransformedKey};
use sha2::{Digest, Sha256, Sha512};

/// A KDBX4 file taken apart. Its payload can be read when ChaCha20 is the outer cipher.
pub struct Sealed {
    /// The outer header, its hash and its HMAC.
    pub head: Vec<u8>,
    pub master_key: Vec<u8>,
    pub iv: Vec<u8>,
    pub hmac_key: Vec<u8>,
}

impl Sealed {
    /// Returns the encrypted payload too.
    pub fn parse(file: &[u8], transformed: &TransformedKey) -> (Self, Vec<u8>) {
        let mut fields = HashMap::new();
        let mut at = 12;
        loop {
            let len = u32::from_le_bytes(file[at + 1..at + 5].try_into().unwrap()) as usize;
            fields.insert(file[at], &file[at + 5..at + 5 + len]);
            let end = file[at] == 0;
            at += 5 + len;
            if end {
                break;
            }
        }
        let (seed, iv) = (fields[&4], fields[&7]);
        let master_key = Sha256::digest([seed, transformed.as_bytes()].concat());
        let sealed = Sealed {
            head: file[..at + 64].to_vec(),
            master_key: master_key.to_vec(),
            iv: iv.to_vec(),
            hmac_key: Sha512::digest([seed, transformed.as_bytes(), &[1]].concat()).to_vec(),
        };

        let mut payload = Vec::new();
        at += 64;
        while at < file.len() {
            let len = u32::from_le_bytes(file[at + 32..at + 36].try_into().unwrap()) as usize;
            payload.extend_from_slice(&file[at + 36..at + 36 + len]);
            at += 36 + len;
        }
        (sealed, payload)
    }

    /// Returns the decrypted payload too, as the file has it: perhaps compressed.
    pub fn open(file: &[u8], transformed: &TransformedKey) -> (Self, Vec<u8>) {
        let (sealed, mut payload) = Self::parse(file, transformed);
        sealed.outer_cipher().apply_keystream(&mut payload);
        (sealed, payload)
    }

    pub fn outer_cipher(&self) -> ChaCha20 {
        ChaCha20::new_from_slices(&self.master_key, &self.iv).unwrap()
    }

    pub fn block_key(&self, index: u64) -> Vec<u8> {
        Sha512::digest([&index.to_le_bytes()[..], &self.hmac_key].concat()).to_vec()
    }

    /// The file with another payload.
    pub fn seal(&self, mut payload: Vec<u8>) -> Vec<u8> {
        self.outer_cipher().apply_keystream(&mut payload);
        let mut file = self.head.clone();
        for (index, block) in [(0u64, &payload[..]), (1, &[])] {
            let index = index.to_le_bytes();
            let len = (block.len() as u32).to_le_bytes();
            let key = self.block_key(u64::from_le_bytes(index));
            let mut hmac = <Hmac<Sha256> as KeyInit>::new_from_slice(&key).unwrap();
            hmac.update(&[&index[..], &len, block].concat());
            file.extend_from_slice(&hmac.finalize().into_bytes());
            file.extend_from_slice(&len);
            file.extend_from_slice(block);
        }
        file
    }
}

pub fn decompress(payload: Vec<u8>, compression: &CompressionConfig) -> Vec<u8> {
    let mut plain = Vec::new();
    match compression {
        CompressionConfig::GZip => {
            flate2::bufread::GzDecoder::new(&payload[..])
                .read_to_end(&mut plain)
                .unwrap();
            plain
        }
        _ => payload,
    }
}

/// The inner stream key in a decompressed payload, which starts with the stream's ID.
pub fn inner_stream_key(payload: &[u8]) -> &[u8] {
    assert_eq!(payload[..5], [1, 4, 0, 0, 0]);
    assert_eq!(payload[9], 2);
    let len = u32::from_le_bytes(payload[10..14].try_into().unwrap()) as usize;
    &payload[14..14 + len]
}
