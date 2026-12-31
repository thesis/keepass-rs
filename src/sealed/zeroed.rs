//! The state of ciphers and hashes holds a key. Without the features `zeroize` that `sealed/Cargo.toml` turns
//! on for these crates, this does not compile.

const fn zeroed_on_drop<T: zeroize::ZeroizeOnDrop>() {}

const _: () = {
    zeroed_on_drop::<chacha20::ChaCha20>();
    zeroed_on_drop::<salsa20::Salsa20>();
    // These hash keys.
    zeroed_on_drop::<sha2::Sha256>();
    zeroed_on_drop::<sha2::Sha512>();
    zeroed_on_drop::<cbc::Decryptor<aes::Aes256>>();
    zeroed_on_drop::<cbc::Decryptor<twofish::Twofish>>();
};
