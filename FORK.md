# Fork divergence from upstream

This is a first-party fork of `keepass-rs`. Branch `kin` is the fork's line:
the one kin pins, with every divergence below and upstream merged in. The
feature branches (`transformed-key`, `header-length-checks` and the rest) are
kept as they are, for pull requests to upstream. Keep this diff minimal and
reviewed; track upstream.

## Tracking upstream

`kin` merges `upstream/master` as it moves; the last merge took upstream up to
`4abbda8` (keep a replaced entry version in history once). Where upstream and
the fork changed the same code, the merge keeps both:

- Timestamps: upstream reads an empty timestamp as the epoch baseline and
  refuses a Base64 one under 8 bytes; the fork already refused the short one,
  so its own check stays and upstream's empty-timestamp case joins it, in
  `jiff`.
- Entry history: upstream looks a history version up by the version's own
  UUID; the fork's fix looks it up by the owning entry's ID, so a version whose
  UUID differs still reads. The fork's lookup stays.
- XML parse: upstream decrypts protected values in document order in a
  pass before deserializing (`src/format/xml_db/protected.rs`). The cancellable
  open consults its check during that pass too, once per megabyte of the
  document.
- Saving: upstream's `DatabaseSaveError::UnsupportedVersion` now carries the
  version, and `Database::upgrade` moves a KDBX 4.0 database to 4.1. The fork's
  capturing and reusing saves return the same error.

## Values read back as they were written

Two misreads in the XML reader are fixed here; upstream still has both.
`tests/value_round_trips.rs` checks the round trips, and `tests/cross_tool.rs`
checks whitespace against keepassxc-cli in both directions.

- **Whitespace** (`src/format/xml_db/protected.rs`): quick-xml's deserializer
  skips text that is only whitespace before it reads a struct's content, and
  it ignores `xml:space`, so `<Value> </Value>` read as an empty field. The
  pass that decrypts protected values now also replaces such a `<Value>`'s
  text in a `<String>` by the same text in base64 and marks it with the
  attribute `WhitespaceBase64`, which `StringValue` decodes. That attribute
  exists only between the pass and the deserializer; a file that already
  carries it fails to open. The writer is unchanged: it writes the text as it
  is, as KeePassXC does.
- **Unicode spaces** (`src/format/xml_db/custom_serde.rs`): `cs_opt_string`
  read any text that `str::trim` empties as missing, which drops U+00A0 and
  other Unicode spaces as well as XML whitespace. Free text (field values,
  group notes, the generator, the database name, description and default user
  name, override URLs, auto-type sequences, custom icon names) reads through
  `cs_opt_text`, which treats only the empty string as missing. Tags still
  read through `cs_opt_string`: KeePass and KeePassXC trim each tag too.
- **Custom data** (`src/format/xml_db/meta.rs`): the reader decoded any custom
  data value that parsed as base64 and returned bytes, so "true", "1000" or
  the empty string came back as `CustomDataValue::Binary`. The XML has no
  marker for bytes, and KeePass and KeePassXC store custom data as strings.
  Every value now reads as `CustomDataValue::String`. A `Binary` value is
  still written as its base64 text and reads back as that text.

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
touch no fork-only file. Upstream now refuses the short Base64 timestamp
too; the other fixes are still the fork's alone.

Test credentials are not written in source: the fixtures' passwords are
in `tests/resources/passwords.txt`, read through `tests/common/mod.rs`
and `src/test_credentials.rs`, and tests that make a database draw a
random password.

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
