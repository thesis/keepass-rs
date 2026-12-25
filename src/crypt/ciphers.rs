use aes::Aes256;
#[cfg(feature = "save_kdbx4")]
use cipher::BlockModeEncrypt;
use cipher::{
    block_padding::{Padding, Pkcs7},
    consts::U16,
    BlockModeDecrypt,
};
use hybrid_array::Array as GenericArray;
use salsa20::{
    cipher::{KeyIvInit, StreamCipher},
    Salsa20,
};
use zeroize::{Zeroize, Zeroizing};

use crate::cancel::{Cancel, Cancelled, CHUNK};
use crate::config::OuterCipherConfig;
use crate::crypt::{calculate_sha256, CryptographyError};

pub(crate) trait Cipher {
    #[cfg(feature = "save_kdbx4")]
    fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptographyError>;
    fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptographyError>;

    #[cfg(feature = "save_kdbx4")]
    /// The number of bytes expected by the cipher as an initialization vector.
    fn iv_size() -> usize
    where
        Self: Sized;

    #[cfg(feature = "save_kdbx4")]
    /// The number of bytes expected by the cipher as a key.
    fn key_size() -> usize
    where
        Self: Sized;
}

#[cfg(feature = "save_kdbx4")]
type Aes256CbcEncryptor = cbc::Encryptor<Aes256>;
type Aes256CbcDecryptor = cbc::Decryptor<Aes256>;
pub(crate) struct AES256Cipher {
    key: Zeroizing<Vec<u8>>,
    iv: Vec<u8>,
}

impl AES256Cipher {
    pub(crate) fn new(key: &[u8], iv: &[u8]) -> Result<Self, CryptographyError> {
        Ok(AES256Cipher {
            key: Vec::from(key).into(),
            iv: Vec::from(iv),
        })
    }
}

impl Cipher for AES256Cipher {
    #[cfg(feature = "save_kdbx4")]
    fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptographyError> {
        let cipher = Aes256CbcEncryptor::new_from_slices(&self.key, &self.iv)?;

        let ciphertext = cipher.encrypt_padded_vec::<Pkcs7>(plaintext);

        Ok(ciphertext)
    }
    fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptographyError> {
        // With a padding error the plaintext is dropped here, and zeroed.
        let mut out = Zeroizing::new(vec![0; ciphertext.len()]);

        let cipher = Aes256CbcDecryptor::new_from_slices(&self.key[..], &self.iv[..])?;

        let len = cipher.decrypt_padded_b2b::<Pkcs7>(ciphertext, &mut out)?.len();

        out.truncate(len);

        Ok(std::mem::take(&mut *out))
    }

    #[cfg(feature = "save_kdbx4")]
    fn iv_size() -> usize {
        16
    }

    #[cfg(feature = "save_kdbx4")]
    fn key_size() -> usize {
        32
    }
}

#[cfg(feature = "save_kdbx4")]
type TwofishCbcEncryptor = cbc::Encryptor<twofish::Twofish>;
type TwofishCbcDecryptor = cbc::Decryptor<twofish::Twofish>;
pub(crate) struct TwofishCipher {
    key: Zeroizing<Vec<u8>>,
    iv: Vec<u8>,
}

impl TwofishCipher {
    pub(crate) fn new(key: &[u8], iv: &[u8]) -> Result<Self, CryptographyError> {
        Ok(TwofishCipher {
            key: Vec::from(key).into(),
            iv: Vec::from(iv),
        })
    }
}

impl Cipher for TwofishCipher {
    #[cfg(feature = "save_kdbx4")]
    fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptographyError> {
        let cipher = TwofishCbcEncryptor::new_from_slices(&self.key, &self.iv)?;

        let ciphertext = cipher.encrypt_padded_vec::<twofish::cipher::block_padding::Pkcs7>(plaintext);

        Ok(ciphertext)
    }

    fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptographyError> {
        let cipher = TwofishCbcDecryptor::new_from_slices(&self.key, &self.iv)?;

        // With a padding error the plaintext is dropped here, and zeroed.
        let mut buf = Zeroizing::new(ciphertext.to_vec());
        cipher.decrypt_padded::<twofish::cipher::block_padding::Pkcs7>(&mut buf)?;
        Ok(std::mem::take(&mut *buf))
    }

    #[cfg(feature = "save_kdbx4")]
    fn iv_size() -> usize {
        16
    }

    #[cfg(feature = "save_kdbx4")]
    fn key_size() -> usize {
        32
    }
}

pub(crate) struct Salsa20Cipher {
    cipher: salsa20::Salsa20,
}

impl Salsa20Cipher {
    pub(crate) fn new(key: &[u8]) -> Result<Self, CryptographyError> {
        let mut key = calculate_sha256(&[key]);
        let iv = GenericArray::from([0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A]);

        let cipher = Salsa20::new(&key, &iv);
        key.as_mut_slice().zeroize();
        Ok(Salsa20Cipher { cipher })
    }
}

impl Cipher for Salsa20Cipher {
    #[cfg(feature = "save_kdbx4")]
    fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptographyError> {
        let mut buffer = Vec::from(plaintext);
        self.cipher.apply_keystream(&mut buffer);
        Ok(buffer)
    }
    fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptographyError> {
        let mut buffer = Vec::from(ciphertext);
        self.cipher.apply_keystream(&mut buffer);
        Ok(buffer)
    }

    #[cfg(feature = "save_kdbx4")]
    fn iv_size() -> usize {
        // or 16
        32
    }

    #[cfg(feature = "save_kdbx4")]
    fn key_size() -> usize {
        32
    }
}

pub(crate) struct ChaCha20Cipher {
    cipher: chacha20::ChaCha20,
}

impl ChaCha20Cipher {
    /// Create as an inner cipher by splitting up a SHA512 hash
    #[allow(clippy::indexing_slicing)] // Slicing is safe because SHA512 output is always 64 bytes
    pub(crate) fn new(key: &[u8]) -> Result<Self, CryptographyError> {
        let mut hash = crate::crypt::calculate_sha512(&[key]);
        let cipher = chacha20::ChaCha20::new_from_slices(&hash[0..32], &hash[32..44]);
        hash.as_mut_slice().zeroize();

        Ok(ChaCha20Cipher { cipher: cipher? })
    }

    /// Create as an outer cipher by separately-specified key and iv
    pub(crate) fn new_key_iv(key: &[u8], iv: &[u8]) -> Result<Self, CryptographyError> {
        Ok(ChaCha20Cipher {
            cipher: chacha20::ChaCha20::new_from_slices(key, iv)?,
        })
    }
}

impl Cipher for ChaCha20Cipher {
    #[cfg(feature = "save_kdbx4")]
    fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptographyError> {
        let mut buffer = Vec::from(plaintext);
        self.cipher.apply_keystream(&mut buffer);
        Ok(buffer)
    }
    fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptographyError> {
        let mut buffer = Vec::from(ciphertext);
        self.cipher.apply_keystream(&mut buffer);
        Ok(buffer)
    }

    #[cfg(feature = "save_kdbx4")]
    fn iv_size() -> usize {
        12
    }

    #[cfg(feature = "save_kdbx4")]
    fn key_size() -> usize {
        32
    }
}

pub(crate) struct PlainCipher;
impl PlainCipher {
    pub(crate) fn new(_: &[u8]) -> Result<Self, CryptographyError> {
        Ok(PlainCipher)
    }
}
impl Cipher for PlainCipher {
    #[cfg(feature = "save_kdbx4")]
    fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptographyError> {
        Ok(Vec::from(plaintext))
    }
    fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptographyError> {
        Ok(Vec::from(ciphertext))
    }

    #[cfg(feature = "save_kdbx4")]
    fn iv_size() -> usize {
        1
    }

    #[cfg(feature = "save_kdbx4")]
    fn key_size() -> usize {
        1
    }
}

/// Why an in-place decryption stopped.
pub(crate) enum InPlaceDecryptError {
    Cryptography(CryptographyError),
    Cancelled,
}

impl From<CryptographyError> for InPlaceDecryptError {
    fn from(e: CryptographyError) -> Self {
        InPlaceDecryptError::Cryptography(e)
    }
}

impl From<Cancelled> for InPlaceDecryptError {
    fn from(_: Cancelled) -> Self {
        InPlaceDecryptError::Cancelled
    }
}

/// Decrypts `buf` in place with an outer cipher, as [`Cipher::decrypt`]
/// does for the whole buffer at once, and returns the plaintext's length
/// (the CBC ciphers strip their PKCS #7 padding). It consults `cancel`
/// before each [`CHUNK`] it decrypts.
pub(crate) fn decrypt_outer_in_place(
    config: &OuterCipherConfig,
    key: &[u8],
    iv: &[u8],
    buf: &mut [u8],
    cancel: &Cancel<'_>,
) -> Result<usize, InPlaceDecryptError> {
    match config {
        OuterCipherConfig::AES256 => cbc_decrypt_in_place(
            Aes256CbcDecryptor::new_from_slices(key, iv).map_err(CryptographyError::from)?,
            buf,
            cancel,
        ),
        OuterCipherConfig::Twofish => cbc_decrypt_in_place(
            TwofishCbcDecryptor::new_from_slices(key, iv).map_err(CryptographyError::from)?,
            buf,
            cancel,
        ),
        OuterCipherConfig::ChaCha20 => {
            let mut cipher = chacha20::ChaCha20::new_from_slices(key, iv).map_err(CryptographyError::from)?;
            for piece in buf.chunks_mut(CHUNK) {
                cancel.checkpoint()?;
                cipher.apply_keystream(piece);
            }
            Ok(buf.len())
        }
    }
}

fn cbc_decrypt_in_place<D: BlockModeDecrypt<BlockSize = U16>>(
    mut mode: D,
    buf: &mut [u8],
    cancel: &Cancel<'_>,
) -> Result<usize, InPlaceDecryptError> {
    let (blocks, tail) = GenericArray::<u8, U16>::slice_as_chunks_mut(buf);
    if !tail.is_empty() {
        return Err(CryptographyError::InvalidPadding(cipher::block_padding::Error).into());
    }
    for piece in blocks.chunks_mut(CHUNK / 16) {
        cancel.checkpoint()?;
        mode.decrypt_blocks(piece);
    }
    let len = Pkcs7::unpad_blocks(blocks)
        .map_err(CryptographyError::from)?
        .len();
    Ok(len)
}

#[cfg(test)]
mod tests {
    /// The crates zero this state on drop only with their `zeroize` features, which Cargo.toml turns
    /// on. Without one of them, this does not compile.
    #[test]
    fn inner_cipher_state_is_zeroed_on_drop() {
        fn zeroed_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        zeroed_on_drop::<salsa20::Salsa20>();
        zeroed_on_drop::<chacha20::ChaCha20>();
        // These hash the inner stream key into the cipher's key.
        zeroed_on_drop::<sha2::Sha256>();
        zeroed_on_drop::<sha2::Sha512>();
    }

    #[test]
    fn outer_cipher_state_is_zeroed_on_drop() {
        fn zeroed_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        zeroed_on_drop::<super::Aes256CbcDecryptor>();
        zeroed_on_drop::<super::TwofishCbcDecryptor>();
        #[cfg(feature = "save_kdbx4")]
        zeroed_on_drop::<(super::Aes256CbcEncryptor, super::TwofishCbcEncryptor)>();
    }
}
