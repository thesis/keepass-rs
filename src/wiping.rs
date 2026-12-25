//! Buffers and gzip streams that leave no copy of their content in freed memory.
//!
//! Downstream fork addition; see `FORK.md`. A decrypted payload holds the inner stream key and the
//! attachments in the clear, so whatever builds, compresses or decompresses one uses these.

use std::{
    hint::black_box,
    io::{self, Read, Write},
    ops::Deref,
};

use flate2::bufread::GzDecoder;
#[cfg(feature = "save_kdbx4")]
use flate2::{bufread::DeflateEncoder, Compression, Crc};
use zeroize::{Zeroize, Zeroizing};

/// Runs `work`, then zeroes the stack it used.
///
/// The hash and HMAC crates leave copies of a key in their stack frames, and so can the compiler
/// when it spills registers. This does not reach the caller's frame, so `work` should return a key
/// in a box.
pub(crate) fn wipe_stack_after<T>(work: impl FnOnce() -> T) -> T {
    // The copies lie up to 8 KiB deep in a release build. Without optimization Argon2 takes over
    // 100, so a build with neither optimization nor debug assertions keeps some.
    const DEPTH: usize = if cfg!(debug_assertions) {
        128 << 10
    } else {
        32 << 10
    };

    #[inline(never)]
    fn run<T>(work: impl FnOnce() -> T) -> T {
        work()
    }

    #[inline(never)]
    fn wipe() {
        [0u8; DEPTH].zeroize();
    }

    let result = run(work);
    wipe();
    result
}

/// Make room for `additional` more bytes in `buf`. When that takes a new allocation, the old one is
/// zeroed before it is freed, which `Vec` does not do.
pub(crate) fn reserve(buf: &mut Zeroizing<Vec<u8>>, additional: usize) {
    let needed = buf.len().saturating_add(additional);
    if needed > buf.capacity() {
        let capacity = needed.max(buf.capacity().saturating_mul(2));
        let mut grown = Zeroizing::new(Vec::with_capacity(capacity));
        grown.extend_from_slice(buf);
        *buf = grown;
    }
}

/// A buffer to write to, zeroed on drop and when it grows.
pub(crate) struct WipingBuffer(Zeroizing<Vec<u8>>);

impl WipingBuffer {
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        WipingBuffer(Zeroizing::new(Vec::with_capacity(capacity)))
    }

    /// Append what `reader` has left.
    pub(crate) fn append_from(&mut self, reader: &mut impl Read) -> io::Result<()> {
        const STEP: usize = 32 << 10;

        let buf = &mut self.0;
        let mut filled = buf.len();
        loop {
            if filled == buf.len() {
                reserve(buf, STEP);
                let capacity = buf.capacity();
                buf.resize(capacity, 0);
            }
            match reader.read(buf.get_mut(filled..).unwrap_or_default()) {
                Ok(0) => {
                    buf.truncate(filled);
                    return Ok(());
                }
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }

    pub(crate) fn into_inner(self) -> Zeroizing<Vec<u8>> {
        self.0
    }
}

impl Deref for WipingBuffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl Write for WipingBuffer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        reserve(&mut self.0, data.len());
        self.0.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Decompresses a gzip stream, and zeroes the 32 KiB window of its output on drop.
///
/// It reads its input where that is. `flate2::read::GzDecoder` would copy it to a buffer of its own.
pub(crate) struct Gunzip<'a>(GzDecoder<&'a [u8]>);

impl<'a> Gunzip<'a> {
    pub(crate) fn new(input: &'a [u8]) -> Self {
        Gunzip(GzDecoder::new(input))
    }
}

impl Read for Gunzip<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.0.read(out)
    }
}

impl Drop for Gunzip<'_> {
    fn drop(&mut self) {
        // miniz_oxide zeroes the window when it is reset.
        self.0.reset(&[]);
        // Without this the compiler may skip writes to memory that is freed next.
        black_box(&mut self.0);
    }
}

/// Decompress a gzip stream.
pub(crate) fn gunzip(input: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut out = WipingBuffer::with_capacity(input.len());
    out.append_from(&mut Gunzip::new(input))?;
    Ok(out.into_inner())
}

/// Compress to a gzip stream, and zero the compressor's copies of `input`.
///
/// `flate2`'s gzip encoders cannot be reset, and its deflate encoder can. So this writes the gzip
/// header and trailer itself.
#[cfg(feature = "save_kdbx4")]
pub(crate) fn gzip(input: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    struct Deflate<'a>(DeflateEncoder<&'a [u8]>);

    impl Drop for Deflate<'_> {
        fn drop(&mut self) {
            self.0.reset(&[]);
            black_box(&mut self.0);
        }
    }

    let mut out = WipingBuffer::with_capacity(input.len() / 2);
    // Deflate, no flags, no time, no hint of the level, and an unknown operating system.
    out.write_all(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff])?;
    out.append_from(&mut Deflate(DeflateEncoder::new(input, Compression::default())).0)?;

    let mut crc = Crc::new();
    crc.update(input);
    out.write_all(&crc.sum().to_le_bytes())?;
    out.write_all(&crc.amount().to_le_bytes())?;
    Ok(out.into_inner())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_buffer_keeps_its_content_as_it_grows() {
        let mut buffer = WipingBuffer::with_capacity(0);
        buffer.write_all(b"written ").unwrap();
        let long = vec![7; 100_000];
        buffer.append_from(&mut &long[..]).unwrap();
        buffer.write_all(b" and more").unwrap();
        assert_eq!(*buffer, [b"written ", &long[..], b" and more"].concat()[..]);
    }

    #[test]
    #[cfg(feature = "save_kdbx4")]
    fn gzip_streams_read_back() {
        let varied: Vec<u8> = (0..300_000u32).map(|n| (n.wrapping_mul(n) >> 7) as u8).collect();
        for data in [&b""[..], b"short", &varied, &[0; 1 << 20]] {
            let zipped = gzip(data).unwrap();
            assert!(*gunzip(&zipped).unwrap() == data);

            // flate2 checks the header, the checksum and the length.
            let mut read = Vec::new();
            flate2::read::GzDecoder::new(&zipped[..])
                .read_to_end(&mut read)
                .unwrap();
            assert!(read == data);
        }
    }

    #[test]
    #[cfg(feature = "save_kdbx4")]
    fn broken_gzip_streams_give_the_errors_of_flate2() {
        let zipped = gzip(&b"some text ".repeat(100)).unwrap();
        for len in 0..zipped.len() {
            let mut broken = zipped.to_vec();
            #[allow(clippy::indexing_slicing)]
            {
                broken[len] ^= 0x55;
            }
            for input in [zipped.get(..len).unwrap(), &broken] {
                let mut read = Vec::new();
                let expected = flate2::read::GzDecoder::new(input).read_to_end(&mut read);
                match (gunzip(input), expected) {
                    (Ok(data), Ok(_)) => assert_eq!(*data, read),
                    (Err(e), Err(expected)) => {
                        assert_eq!((e.kind(), e.to_string()), (expected.kind(), expected.to_string()))
                    }
                    (found, expected) => panic!("{}: {:?}, {:?}", len, found, expected),
                }
            }
        }
    }
}
