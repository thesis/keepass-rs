//! A program that does not build without the full protection. Not a test of
//! its own: CI copies it to the examples and tries to build it.

const _: () = assert!(
    sealed_values::PROTECTION.is_locked(),
    "this target has no locked memory for secrets"
);

fn main() {}
