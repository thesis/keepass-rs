//! A program that does not build without the full protection.

const _: () = assert!(
    sealed_values::PROTECTION.is_locked(),
    "this target has no locked memory for secrets"
);

fn main() {}
