#![no_main]

libfuzzer_sys::fuzz_target!(|input: &[u8]| sealed_values_fuzz::write_read(input));
