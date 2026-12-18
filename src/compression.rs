use flate2::read::GzDecoder;
#[cfg(feature = "save_kdbx4")]
use flate2::write::GzEncoder;
#[cfg(feature = "save_kdbx4")]
use flate2::Compression as Flate2Compression;
use std::convert::TryInto;
use std::io::Read;
#[cfg(feature = "save_kdbx4")]
use std::io::Write;

use zeroize::Zeroizing;

use crate::cancel::{Cancel, Cancelled, CHUNK};

pub trait Compression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error>;
    fn decompress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error>;
}

pub struct NoCompression;

impl Compression for NoCompression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        Ok(in_buffer.to_vec())
    }
    fn decompress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        Ok(in_buffer.to_vec())
    }
}

pub struct GZipCompression;

impl Compression for GZipCompression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        let mut res = Vec::new();
        let mut encoder = GzEncoder::new(&mut res, Flate2Compression::default());
        encoder.write_all(in_buffer)?;
        encoder.flush()?;
        encoder.finish()?;
        Ok(res)
    }
    fn decompress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        let mut res = Vec::new();
        let mut decoder = GzDecoder::new(in_buffer);
        decoder.read_to_end(&mut res)?;
        Ok(res)
    }
}

/// Why a cancellable decompression stopped.
pub(crate) enum DecompressError {
    Io(std::io::Error),
    Cancelled,
}

/// Decompresses a gzip stream as [`GZipCompression::decompress`] does,
/// consulting `cancel` before each [`CHUNK`] of output.
///
/// The output is sized up front from the length the gzip trailer gives,
/// so it does not grow by reallocation, which would leave freed copies of
/// the plaintext behind, unless that length is wrong.
pub(crate) fn gunzip_cancellable(
    in_buffer: &[u8],
    cancel: &Cancel<'_>,
) -> Result<Zeroizing<Vec<u8>>, DecompressError> {
    // The trailer's last four bytes are the length modulo 2^32. DEFLATE
    // expands at most 1032 times, which bounds a wrong one.
    let declared = in_buffer
        .len()
        .checked_sub(4)
        .and_then(|at| in_buffer.get(at..))
        .and_then(|size| size.try_into().ok())
        .map_or(0, |size: [u8; 4]| u32::from_le_bytes(size) as usize);
    // One byte more than the output, so the read that finds the end of
    // the stream still fits.
    let capacity = declared
        .min(in_buffer.len().saturating_mul(1032))
        .saturating_add(1);
    let mut out = Zeroizing::new(Vec::with_capacity(capacity));
    let mut decoder = GzDecoder::new(in_buffer);
    loop {
        cancel
            .checkpoint()
            .map_err(|Cancelled| DecompressError::Cancelled)?;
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
                Err(e) => return Err(DecompressError::Io(e)),
            }
        }
        out.truncate(start + filled);
        if filled < len {
            return Ok(out);
        }
    }
}
