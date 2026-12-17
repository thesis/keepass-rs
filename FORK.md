# Fork divergence from upstream

This is a first-party fork of `keepass-rs`. Branch `transformed-key` adds the
ability to capture and re-supply the post-KDF **transformed key** so a caller
can skip the (expensive) Argon2id KDF on a repeat open of the same on-disk
database state. Keep this diff minimal and reviewed; track upstream.

## What changed

- **`src/transformed_key.rs`** (new): `TransformedKey`, a 32-byte newtype. The
  bytes live in `shrouded` secure memory (mlock, guard pages, `MADV_DONTDUMP`,
  zeroize-on-drop). No `Clone`, no `Display`.
- **`Database::open_capturing_key`** (`src/db/open.rs`): a normal open that, for
  KDBX4, also returns the `TransformedKey` it derived (`None` for KDBX3/KDB).
- **`Database::open_with_transformed_key`** (`src/db/open.rs`): open a KDBX4
  database from a supplied `TransformedKey`, skipping the KDF. The key is
  combined with the file's master seed and verified by the header HMAC, so a
  stale/wrong key fails and never decrypts (fails closed).
- **`Database::save_capturing_key`** (`src/db/save.rs`): like `save`, returning
  the transformed key derived under the freshly-rotated KDF seed.
- **`src/format/kdbx4/{parse,dump}.rs`**: the decrypt path is refactored so the
  transformed key is obtained either by running the KDF or from a supplied
  value (`Kdbx4KeySource`); everything after — master-key combine, HMAC verify,
  decrypt — is shared, so the supplied-key path is identical to a normal open
  except for skipping the KDF.

## New dependency

- **`shrouded`** (crates.io): secure-memory backing for `TransformedKey`.
  Upstream may not want this; it is intentional for our use case (the
  transformed key is a vault-password-equivalent and must not sit in plain,
  swappable, dumpable memory).

Tests: `tests/transformed_key.rs` (round-trip, wrong-key HMAC rejection, save
returns a usable key, key bound to the rotating salt).

## Malformed files give errors, not panics

Parsing no longer panics on a header field shorter than the number it
holds, a length that overflows `usize` on 32-bit targets, a KDB payload
with too much padding, a Base64 timestamp under 8 bytes, or an entry
history whose versions carry other UUIDs. Each now gives an error.
`tests/malformed_headers.rs` opens a fixture truncated at every length
and with single header bytes changed. These fixes suit upstream and
touch no fork-only file.

- **`Database::get_kdf_config`** (`src/db/open.rs`): read the KDF
  parameters from a header without a key and without running the KDF, so
  a caller can refuse a file whose KDF would cost too much.

## Cancellable open with a transformed key

- **`Database::open_with_transformed_key_cancellable`** (`src/db/open.rs`):
  `open_with_transformed_key` with a `proceed: &dyn Fn() -> bool` check.
  The open consults it at least once per megabyte of each stage that
  scales with the file: reading the source, checking the HMAC block
  stream (inside a block too, so one large block is checked in pieces),
  decrypting, decompressing, copying each attachment out of the inner
  header, the XML parse (which reads through a reader that fails once
  `proceed` says stop), and wiping the buffers. Once `proceed` returns
  false the open stops at that point and fails with the new
  `DatabaseOpenError::Cancelled`. A caller uses it to drop an open whose
  reason went away mid-way, such as a password manager that locks while
  a save reads its file back.
- **`src/cancel.rs`** (new): the `Cancel` check, the chunk size, the
  reader the XML parse reads through, and a chunked wipe.
- **The KDBX4 decrypt path** (`src/format/kdbx4/parse.rs`) is restructured
  into bounded steps with the libraries' own primitives: HMAC per piece
  of a block, CBC `decrypt_blocks` and ChaCha20 `apply_keystream` in
  place per megabyte with the PKCS #7 padding stripped from the last
  block, and `GzDecoder` read a megabyte at a time into a buffer sized
  from the gzip trailer. The format logic is unchanged, and every
  existing open runs the same steps with a check that never cancels.
- **Wiping**: on every exit, the cancellable open zeroes the decrypted
  payload, the decompressed payload and the inner stream key. The other
  KDBX4 opens share that code and zero the same buffers, though they
  still pass the XML on as a copy that is not zeroed. In the cancellable
  open the attachments move into the `Database` instead of being cloned,
  and the XML is parsed where it sits.

Largest work between two consultations, measured in release on a
database with a 64 MiB attachment (`longest_gap_between_consultations`):
about 4 to 6 ms, a megabyte of HMAC-SHA-256. After the last consultation
the parsed XML becomes a `Database` (about 5 ms for 200 entries; it grows
with the entries, not with attachments). Tests: `tests/cancel_open.rs`.

## Timestamps: jiff, not chrono

Every public timestamp is a `jiff::civil::DateTime` here, where upstream
uses chrono's `NaiveDateTime`. RustSec marks chrono unmaintained
(RUSTSEC-2026-0543). The change is a single commit,
`feat!: replace chrono with jiff`, that touches no fork-only file and
applies to upstream's master as of 26cb076. Drop this section if
upstream moves off chrono.
