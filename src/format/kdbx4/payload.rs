//! Checks, decrypts and decompresses what is in a KDBX4 file, in steps that a caller can stop.
//!
//! Downstream fork addition; see `FORK.md`. It works in ordinary memory, and wipes each buffer when it
//! is done with it.

use std::{
    convert::{TryFrom, TryInto},
    io::Read,
    ops::Deref,
};

use byteorder::{ByteOrder, LittleEndian};
use cipher::{
    block_padding::{Padding, Pkcs7},
    consts::U16,
    BlockModeDecrypt, KeyIvInit, StreamCipher,
};
use flate2::read::GzDecoder;
use hmac::{Hmac, KeyInit, Mac};
use hybrid_array::{typenum::U64, Array};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use super::{
    KDBX4OuterHeader, Kdbx4InnerHeaderError, Kdbx4OpenError, INNER_HEADER_BINARY_ATTACHMENTS, INNER_HEADER_END,
    INNER_HEADER_RANDOM_STREAM_ID, INNER_HEADER_RANDOM_STREAM_KEY,
};
use crate::{
    config::{CompressionConfig, InnerCipherConfig, OuterCipherConfig},
    crypt::{self, CryptographyError},
    db::{DatabaseFormatError, DatabaseOpenError, Value},
    format::{
        get_slice,
        hmac_block_stream::{get_hmac_block_key, BlockStreamError, HMAC_KEY_END},
    },
    key::DatabaseKeyError,
    sealed::{
        cancel::{wipe, Cancel, Cancelled, CHUNK},
        InnerCipher,
    },
    variant::protected,
    TransformedKey,
};

impl From<Cancelled> for DatabaseOpenError {
    fn from(_: Cancelled) -> Self {
        DatabaseOpenError::Cancelled
    }
}

fn format_error(error: impl Into<Kdbx4OpenError>) -> DatabaseOpenError {
    DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(error.into()))
}

/// What is in a KDBX4 file, decrypted. The protected values in its XML are still encrypted.
pub(super) struct Payload {
    pub(super) attachments: Vec<Value<Vec<u8>>>,
    pub(super) inner_cipher_config: InnerCipherConfig,
    pub(super) inner_cipher: Box<dyn InnerCipher>,
    pub(super) xml: Xml,
}

/// The XML of a file, where it was decrypted: behind the inner header.
pub(super) struct Xml {
    data: Zeroizing<Vec<u8>>,
    start: usize,
}

impl Deref for Xml {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.data.get(self.start..).unwrap_or_default()
    }
}

impl Xml {
    /// Zero it. This asks `cancel` before each [`CHUNK`]. A drop zeroes it too, all at once.
    pub(super) fn wipe(mut self, cancel: &Cancel<'_>) -> Result<(), Cancelled> {
        wipe(&mut self.data, cancel)
    }
}

impl Payload {
    /// Check the key, then decrypt and decompress the payload. It asks `cancel` before each [`CHUNK`].
    pub(super) fn read(
        header: &KDBX4OuterHeader,
        header_data: &[u8],
        header_hmac: &[u8],
        blocks: &[u8],
        key: &TransformedKey,
        cancel: &Cancel<'_>,
    ) -> Result<Self, DatabaseOpenError> {
        let mut hmac_key = crypt::calculate_sha512(&[&header.master_seed, key.as_bytes(), &HMAC_KEY_END]);
        let header_hmac_key = get_hmac_block_key(u64::MAX, &hmac_key);

        // verify credentials
        #[allow(clippy::expect_used)] // HMAC block key is always correctly sized, so this can't fail
        if header_hmac
            != crypt::calculate_hmac(&[header_data], &header_hmac_key)
                .expect("HMAC block key always correctly sized")
                .as_slice()
        {
            return Err(DatabaseKeyError::IncorrectKey.into());
        }

        let blocks = read_blocks(blocks, &hmac_key, cancel);
        hmac_key.as_mut_slice().zeroize();
        let mut decrypted = blocks?;

        let mut master_key = crypt::calculate_sha256(&[header.master_seed.as_ref(), key.as_bytes()]);
        let len = decrypt(
            &header.outer_cipher_config,
            &master_key,
            &header.outer_iv,
            &mut decrypted,
            cancel,
        );
        master_key.as_mut_slice().zeroize();
        decrypted.truncate(len?);

        let mut data = match header.compression_config {
            CompressionConfig::None => decrypted,
            CompressionConfig::GZip => {
                let data = gunzip(&decrypted, cancel)?;
                wipe(&mut decrypted, cancel)?;
                data
            }
        };

        let inner = InnerHeader::parse(&mut data, cancel)?;
        let inner_cipher = inner.cipher.get_cipher(&inner.key)?;
        Ok(Payload {
            attachments: inner.attachments,
            inner_cipher_config: inner.cipher,
            inner_cipher,
            xml: Xml {
                data,
                start: inner.end,
            },
        })
    }
}

/// Check the HMAC of each block, and put the blocks together.
fn read_blocks(
    data: &[u8],
    key: &Array<u8, U64>,
    cancel: &Cancel<'_>,
) -> Result<Zeroizing<Vec<u8>>, DatabaseOpenError> {
    // The blocks' data is shorter than the stream, so this never grows.
    let mut out = Zeroizing::new(Vec::with_capacity(data.len()));
    let mut pos = 0;
    let mut block_index: u64 = 0;

    while pos < data.len() {
        let eof = || format_error(BlockStreamError::Eof);
        let hmac = get_slice(data, pos, 32).ok_or_else(eof)?;
        let size_bytes = get_slice(data, pos + 32, 4).ok_or_else(eof)?;
        let size = LittleEndian::read_u32(size_bytes) as usize;
        let block = get_slice(data, pos + 36, size).ok_or_else(eof)?;

        #[allow(clippy::expect_used)] // Block stream key is always correctly sized, so this can't fail
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&get_hmac_block_key(block_index, key))
            .expect("Block stream key always correctly sized");
        mac.update(&block_index.to_le_bytes());
        mac.update(size_bytes);
        for piece in block.chunks(CHUNK) {
            cancel.checkpoint()?;
            mac.update(piece);
            out.extend_from_slice(piece);
        }
        if hmac != mac.finalize().into_bytes().as_slice() {
            return Err(format_error(BlockStreamError::BlockHashMismatch { block_index }));
        }

        pos += 36 + size;
        block_index += 1;
        if size == 0 {
            break;
        }
    }

    Ok(out)
}

/// Decrypt `buf` where it is, and return the length of the plaintext, which is without the padding of CBC.
fn decrypt(
    config: &OuterCipherConfig,
    key: &[u8],
    iv: &[u8],
    buf: &mut [u8],
    cancel: &Cancel<'_>,
) -> Result<usize, DatabaseOpenError> {
    fn cbc(
        mut mode: impl BlockModeDecrypt<BlockSize = U16>,
        buf: &mut [u8],
        cancel: &Cancel<'_>,
    ) -> Result<usize, DatabaseOpenError> {
        let (blocks, tail) = Array::<u8, U16>::slice_as_chunks_mut(buf);
        if !tail.is_empty() {
            return Err(CryptographyError::InvalidPadding(cipher::block_padding::Error).into());
        }
        for piece in blocks.chunks_mut(CHUNK / 16) {
            cancel.checkpoint()?;
            mode.decrypt_blocks(piece);
        }
        let plain = Pkcs7::unpad_blocks(blocks).map_err(CryptographyError::from)?;
        Ok(plain.len())
    }

    let error = CryptographyError::from;
    match config {
        OuterCipherConfig::AES256 => {
            let mode = cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv).map_err(error)?;
            cbc(mode, buf, cancel)
        }
        OuterCipherConfig::Twofish => {
            let mode = cbc::Decryptor::<twofish::Twofish>::new_from_slices(key, iv).map_err(error)?;
            cbc(mode, buf, cancel)
        }
        OuterCipherConfig::ChaCha20 => {
            let mut stream = chacha20::ChaCha20::new_from_slices(key, iv).map_err(error)?;
            for piece in buf.chunks_mut(CHUNK) {
                cancel.checkpoint()?;
                stream.apply_keystream(piece);
            }
            Ok(buf.len())
        }
    }
}

/// Decompress a gzip stream.
///
/// The output is sized up front from the length the gzip trailer gives,
/// so it does not grow by reallocation, which would leave freed copies of
/// the plaintext behind, unless that length is wrong.
fn gunzip(input: &[u8], cancel: &Cancel<'_>) -> Result<Zeroizing<Vec<u8>>, DatabaseOpenError> {
    // The trailer's last four bytes are the length modulo 2^32. DEFLATE
    // expands at most 1032 times, which bounds a wrong one.
    let declared = input
        .len()
        .checked_sub(4)
        .and_then(|at| input.get(at..))
        .and_then(|size| size.try_into().ok())
        .map_or(0, |size: [u8; 4]| u32::from_le_bytes(size) as usize);
    // One byte more than the output, so the read that finds the end of
    // the stream still fits.
    let capacity = declared.min(input.len().saturating_mul(1032)).saturating_add(1);
    let mut out = Zeroizing::new(Vec::with_capacity(capacity));
    let mut decoder = GzDecoder::new(input);
    loop {
        cancel.checkpoint()?;
        let start = out.len();
        // Within the capacity while there is room, so the buffer grows
        // only when the declared length was short.
        let room = out.capacity() - start;
        let len = if room > 0 { room.min(CHUNK) } else { CHUNK };
        out.resize(start + len, 0);
        let mut filled = 0;
        while let Some(rest) = out.get_mut(start + filled..start + len) {
            if rest.is_empty() {
                break;
            }
            match decoder.read(rest) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
        out.truncate(start + filled);
        if filled < len {
            return Ok(out);
        }
    }
}

struct InnerHeader {
    cipher: InnerCipherConfig,
    key: Zeroizing<Vec<u8>>,
    attachments: Vec<Value<Vec<u8>>>,
    /// Where the XML starts.
    end: usize,
}

impl InnerHeader {
    /// Parse the inner header at the start of `data`. The inner stream key moves out of `data`: its
    /// bytes there are zeroed, since the XML beside it holds the values it opens.
    fn parse(data: &mut [u8], cancel: &Cancel<'_>) -> Result<Self, DatabaseOpenError> {
        let eof = || format_error(Kdbx4InnerHeaderError::UnexpectedEof);
        let mut pos = 0;
        let mut cipher = None;
        let mut key = None;
        let mut attachments = Vec::new();

        loop {
            // Before each field, as an attachment can be large.
            cancel.checkpoint()?;

            let entry_type = *data.get(pos).ok_or_else(eof)?;
            let entry_length = get_slice(data, pos + 1, 4).ok_or_else(eof)?;
            let entry_length: usize = LittleEndian::read_u32(entry_length) as usize;
            let entry = get_slice(data, pos + 5, entry_length).ok_or_else(eof)?;
            pos += 5 + entry_length;

            match entry_type {
                INNER_HEADER_END => break,

                INNER_HEADER_RANDOM_STREAM_ID => {
                    let id = LittleEndian::read_u32(entry.get(..4).ok_or_else(eof)?);
                    let id = InnerCipherConfig::try_from(id).map_err(Kdbx4InnerHeaderError::from);
                    cipher = Some(id.map_err(format_error)?);
                }

                INNER_HEADER_RANDOM_STREAM_KEY => {
                    key = Some(Zeroizing::new(entry.to_vec()));
                    if let Some(entry) = data.get_mut(pos - entry_length..pos) {
                        entry.zeroize();
                    }
                }

                INNER_HEADER_BINARY_ATTACHMENTS => {
                    let (flags, content) = entry.split_first().ok_or_else(eof)?;
                    // Copied a chunk at a time, as an attachment can be large.
                    let mut copy = Zeroizing::new(Vec::with_capacity(content.len()));
                    for piece in content.chunks(CHUNK) {
                        cancel.checkpoint()?;
                        copy.extend_from_slice(piece);
                    }
                    let copy = std::mem::take(&mut *copy);
                    attachments.push(if flags & 0x01 != 0 {
                        protected(copy)?
                    } else {
                        Value::unprotected(copy)
                    });
                }

                _ => return Err(format_error(Kdbx4InnerHeaderError::InvalidEntry(entry_type))),
            }
        }

        let missing = |field| format_error(Kdbx4InnerHeaderError::Incomplete(field));
        Ok(InnerHeader {
            cipher: cipher.ok_or_else(|| missing("Inner random stream"))?,
            key: key.ok_or_else(|| missing("Inner random stream key"))?,
            attachments,
            end: pos,
        })
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn parse(data: &mut [u8]) -> Result<InnerHeader, DatabaseOpenError> {
        InnerHeader::parse(data, &Cancel::never())
    }

    fn is_cut_off(result: Result<InnerHeader, DatabaseOpenError>) -> bool {
        matches!(
            result,
            Err(DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(
                Kdbx4OpenError::InnerHeader(Kdbx4InnerHeaderError::UnexpectedEof)
            )))
        )
    }

    #[test]
    fn short_inner_random_stream_id() {
        for len in 0..4 {
            let mut header = vec![INNER_HEADER_RANDOM_STREAM_ID];
            header.extend_from_slice(&(len as u32).to_le_bytes());
            header.extend_from_slice(&[0u8; 4][..len]);

            assert!(is_cut_off(parse(&mut header)));
        }
    }

    #[test]
    fn inner_stream_key_moves_out_of_the_payload() {
        let entry = |entry_type: u8, content: &[u8]| {
            let mut entry = vec![entry_type];
            entry.extend_from_slice(&(content.len() as u32).to_le_bytes());
            entry.extend_from_slice(content);
            entry
        };
        // The key is also in the first of two key entries, of which the last counts.
        let payload = |first: &[u8], last: &[u8]| {
            [
                entry(INNER_HEADER_RANDOM_STREAM_KEY, first),
                entry(INNER_HEADER_RANDOM_STREAM_ID, &3u32.to_le_bytes()),
                entry(INNER_HEADER_RANDOM_STREAM_KEY, last),
                entry(INNER_HEADER_BINARY_ATTACHMENTS, b"\0attachment"),
                entry(INNER_HEADER_END, b""),
                b"<KeePassFile>".to_vec(),
            ]
            .concat()
        };

        let mut data = payload(&[7; 64], &[9; 32]);
        let header = parse(&mut data).unwrap();

        assert_eq!(*header.key, [9; 32]);
        assert_eq!(header.attachments, [Value::unprotected(b"attachment".to_vec())]);
        assert_eq!(&data[header.end..], b"<KeePassFile>");
        assert_eq!(data, payload(&[0; 64], &[0; 32]));
    }

    #[test]
    fn inner_header_entry_longer_than_the_payload() {
        let mut header = vec![INNER_HEADER_BINARY_ATTACHMENTS];
        header.extend_from_slice(&u32::MAX.to_le_bytes());
        header.extend_from_slice(&[0u8; 16]);

        assert!(is_cut_off(parse(&mut header)));
    }

    #[test]
    fn block_longer_than_the_stream() {
        let mut stream = vec![0u8; 32];
        stream.extend_from_slice(&u32::MAX.to_le_bytes());
        stream.extend_from_slice(&[0u8; 16]);

        assert!(matches!(
            read_blocks(&stream, &Array::default(), &Cancel::never()),
            Err(DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(
                Kdbx4OpenError::BlockStream(BlockStreamError::Eof)
            )))
        ));
    }
}
