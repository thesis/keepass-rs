//! What the feature `sealed` adds: a key to keep between opens and saves, an open that can be stopped,
//! and protected values that stay out of the XML document.
//!
//! Downstream fork addition; see `FORK.md`.

pub(crate) mod cancel;
mod database;
pub(crate) mod transformed_key;
mod zeroed;
