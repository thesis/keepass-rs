//! How long the most common operations take, for one password. Not a test:
//! run it with optimization, and ask for it with `--ignored`. The runner for
//! WebAssembly cannot ask for that, so there it always runs.
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::hint::black_box;
use std::sync::Arc;

use sealed_values::{Cipher, SealedValue, StreamKey, PROTECTION};

#[cfg(target_arch = "wasm32")]
use wasm_bindgen_test::{console_log as println, wasm_bindgen_test as test};

/// Milliseconds since some moment.
fn now() -> f64 {
    #[cfg(target_arch = "wasm32")]
    return js_sys::Date::now();
    #[cfg(not(target_arch = "wasm32"))]
    {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        START.get_or_init(std::time::Instant::now).elapsed().as_secs_f64() * 1e3
    }
}

/// The middle one of nine rounds, in microseconds for one call.
fn time(name: &str, mut work: impl FnMut()) {
    const CALLS: u32 = 20_000;
    let mut rounds: Vec<f64> = (0..9)
        .map(|_| {
            let start = now();
            (0..CALLS).for_each(|_| work());
            (now() - start) * 1e3 / f64::from(CALLS)
        })
        .collect();
    rounds.sort_by(f64::total_cmp);
    println!("{name:<8} {:>7.2} us", rounds.get(4).unwrap());
}

#[test]
#[cfg_attr(not(target_arch = "wasm32"), ignore = "it measures, and checks nothing")]
fn how_long_one_password_takes() {
    let password = b"correct horse battery";
    let key = Arc::new(StreamKey::new(Cipher::ChaCha20, b"key").unwrap());
    let value = SealedValue::from_file(&key, 1000, password.to_vec());
    // Keeps the key for new values, as an open vault does.
    let kept = SealedValue::seal(password).unwrap();
    println!("{PROTECTION:?}");
    time("reveal", || drop(black_box(value.reveal().unwrap())));
    time("seal", || drop(black_box(SealedValue::seal(password).unwrap())));
    time("is_same", || {
        black_box(value.is_same(&kept).unwrap());
    });
}
