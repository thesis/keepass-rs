# Fork divergence from upstream

This is a first-party fork of `keepass-rs`. Branch `kin` is the fork's line:
the one kin pins, with every divergence below and upstream merged in. The
feature branches (`transformed-key`, `header-length-checks` and the rest) are
kept as they are, for pull requests to upstream.

The fork may differ from upstream only in the files `fork/interfaces` lists,
and in each by no more lines than the list allows. A check enforces that on
every pull request, so the difference stays reviewed and upstream stays
mergeable.

## The interface rule

Three files under `fork/` hold the rule:

```
fork/upstream-base          the upstream commit the fork last merged
fork/interfaces             every file that differs from that commit,
                            with a reason and a line budget
fork/check-interfaces.sh    compares the two with the tree
```

An interface is a file where the fork meets upstream: upstream has it, and
the fork changes it. `fork/interfaces` gives each one a line: a budget, the
path and the reason. The budget is the most lines the file may differ by
from the base, counting lines added plus lines removed as `git diff
--numstat` does. Files upstream does not have are listed as `fork-only`,
with no budget. The list is grouped by purpose, so it reads as a summary of
what the fork changes.

`fork/check-interfaces.sh` fails when:

- a file differs from the base and is not in the list;
- a listed file differs by more lines than its budget;
- a listed file no longer differs, so the list shrinks only by an edit
  that removes the line;
- the branch has not merged the commit `fork/upstream-base` names.

It then prints the size of the divergence, by group and in total. Run it
before pushing:

```sh
sh fork/check-interfaces.sh
```

It reads the working tree, so it sees changes not yet committed. It needs
the base commit in the repository; `--fetch` gets it from upstream when it
is missing, as in a shallow clone. `fork/check-interfaces-test.sh` tests the
check itself. The `Fork Interfaces` workflow runs both on every pull request
and on every push to `kin`.

### Changing the fork

- **A change inside an interface** needs nothing more while the file stays
  within its budget. When it outgrows the budget, raise the budget in the
  same pull request and give the reason in the commit message.
- **A change to a file outside the interfaces** needs a new line in
  `fork/interfaces`, under the group it serves or a new group, with its
  reason. Set the budget at the lines the file differs by plus a tenth, and
  at least 5 more.
- **A new file** is listed as `fork-only`. Prefer one: upstream never
  conflicts with a file it does not have. Put new code in a fork-only
  module and keep the change to upstream's file to the call into it.
- **An interface that goes away**, because upstream took the change or the
  fork dropped it, has its line removed.

## Tracking upstream

The `Upstream Merge` workflow runs every week. It merges `upstream/master`
into `kin` on the runner, runs the interface check against the new base and
runs the tests. The run fails when the merge conflicts, when the result
falls outside the interfaces, or when a test fails. It pushes nothing. To
take a new upstream:

1. Fetch upstream and merge it into a branch from `kin`:

   ```sh
   git fetch upstream
   git switch -c merge-upstream origin/kin
   git merge upstream/master
   ```

2. Resolve the conflicts. They can only be in the interfaces;
   `fork/interfaces` says why the fork changed each file. Record under
   "Merged so far", below, each place where upstream and the fork changed
   the same code and what the merge kept.
3. Put the merged commit in `fork/upstream-base`, as part of the merge
   commit:

   ```sh
   git rev-parse upstream/master
   ```

4. Run `sh fork/check-interfaces.sh`. Remove the line of each interface that
   no longer differs. Where a file now exceeds its budget because of how the
   conflict resolved, raise the budget and give the reason in the commit
   message. A file that newly differs needs a line, as for any change.
5. Run the tests, `cargo test --all-features`, then open a pull request
   to `kin`.

### Merged so far

The last merge took upstream up to `4abbda8` (keep a replaced entry version
in history once). Where upstream and the fork changed the same code, the
merge keeps both:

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

## The feature `sealed`

```
                 +--> feature off: upstream's code
   keepass ------+
                 +--> feature on:  the fork's code, in files of its own
```

The feature `sealed` turns on what the fork adds: a key to keep between opens
and saves, an open that can be stopped, and protected values that stay out of
the XML document. The sections below describe each.

Without the feature, this crate is upstream's, with upstream's names and types,
and the few fixes that the sections below list. The code that the feature
replaces stays in upstream's files, behind `#[cfg(not(feature = "sealed"))]`.
So most merges of upstream have no conflict there, and
both builds can be tested against each other.

The fork's code is in these files:

```
src/sealed/                      keys to keep, cancelling
src/format/kdbx4/sealed.rs       the KDBX4 reader and writer
src/format/kdbx4/payload.rs      what the reader decrypts, in ordinary memory
src/format/xml_db/deferred.rs    reads and writes the XML
src/variant.rs                   names that differ between the builds
```

The default build does not have the feature. A program that needs it names
`TransformedKey` or `open_with_transformed_key`, and does not build without it.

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

## A key to keep

All of this needs the feature `sealed`.

- **`src/sealed/transformed_key.rs`** (new): `TransformedKey`, a 32-byte newtype. The
  bytes live in `shrouded` secure memory (mlock, guard pages, `MADV_DONTDUMP`,
  zeroize-on-drop). No `Clone`, no `Display`.
- **`Database::open_capturing_key`** (`src/sealed/database.rs`): a normal open that, for
  KDBX4, also returns the `TransformedKey` it derived (`None` for KDBX3/KDB).
- **`Database::open_with_transformed_key`** (`src/sealed/database.rs`): open a KDBX4
  database from a supplied `TransformedKey`, skipping the KDF. The key is
  combined with the file's master seed and verified by the header HMAC, so a
  stale/wrong key fails and never decrypts (fails closed).
- **`Database::save_capturing_key`** (`src/sealed/database.rs`): like `save`, returning
  the transformed key derived under the freshly-rotated KDF seed.
- **`src/format/kdbx4/sealed.rs`** (new): an open first takes the file apart
  (`Kdbx4File`), then runs the KDF or takes the key that it was given, then
  decrypts. So an open with a transformed key is the same as a normal one but
  for the KDF.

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

- **`Database::get_kdf_config`** (`src/sealed/database.rs`): read the KDF
  parameters from a header without a key and without running the KDF, so
  a caller can refuse a file whose KDF would cost too much. It needs the
  feature `sealed`.

## Cancellable open with a transformed key

This needs the feature `sealed` too.

- **`Database::open_with_transformed_key_cancellable`** (`src/sealed/database.rs`):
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
- **`src/sealed/cancel.rs`** (new): the `Cancel` check, the chunk size, the
  reader the XML parse reads through, and a chunked wipe.
- **The KDBX4 open** (`src/format/kdbx4/payload.rs`, new) works in bounded
  steps with the libraries' own primitives: HMAC per piece of a block, CBC
  `decrypt_blocks` and ChaCha20 `apply_keystream` in place per megabyte with
  the PKCS #7 padding stripped from the last block, and `GzDecoder` read a
  megabyte at a time into a buffer sized from the gzip trailer. All opens of a
  KDBX4 file run the same code, most with a check that never cancels.
- **Wiping**: every KDBX4 open zeroes the decrypted payload, the decompressed
  payload and the inner stream key on every exit. Attachments move into the
  `Database`, and the XML is parsed where it sits.

Largest work between two consultations, measured in release on a
database with a 64 MiB attachment (`longest_gap_between_consultations`):
about 4 to 6 ms, a megabyte of HMAC-SHA-256. After the last consultation
the parsed XML becomes a `Database` (about 5 ms for 200 entries; it grows
with the entries, not with attachments). Tests: `tests/cancel_open.rs`.

## Protected values stay out of the XML document

This needs the feature `sealed` too.

Protected values share one key stream in document order, and serde does
not keep that order. So a pass over the XML finds them before serde reads
it. Upstream's pass (`src/format/xml_db/protected.rs`) decrypts them there and
writes the results back into the document, which puts every password of
the database into one plain buffer and then into the strings of quick-xml
and serde.

Here the pass writes a token in place of each value, and keeps the decrypted
values in a list whose buffers are zeroed on drop
(`src/format/xml_db/deferred.rs`, new). serde reads only tokens. A token can be longer than its
value, so the copy of the document is sized before it is made, and it is zeroed on drop: the
notes and other ordinary text do not stay in freed memory through it. An
entry's string and an attachment in `Meta/Binaries` then take their value
from the list. Each document's tokens hold a random number, so text in a
file cannot name a value.

Any other element marked `Protected` has no protected type in the
`Database`. Its value reads as before, as Base64 text in an ordinary
string. The document holds an XML entity for it, which the deserializer
resolves.

`tests/no_plain_copies.rs` opens a database under an allocator that
records every block as it is freed, and looks there for the protected
values, the document and the inner stream key.

The inner stream key opens every protected value. It sits in a KDBX4
file's decrypted payload, next to the XML that holds them. The parser
copies it into a buffer that is zeroed on drop and zeroes it in the
payload at once. The hashes and ciphers that take the key zero their
state on drop, which needs the `zeroize` features `sealed/Cargo.toml` turns on.
`src/sealed/zeroed.rs` does not compile without them.

What still leaves copies in freed memory:

- gunzip's window, 32 KiB, for a compressed file. It can hold the inner
  stream key, and an attachment that a KDBX4 file marks protected, since
  the payload has attachments in the clear.
- The buffers that build a payload on save. They hold the same.
- The keys that the password and the KDF give, and the parts of a key file.
- The KDBX3 open. It shares the XML code, but its decrypted payload is in
  plain vectors. The file's header carries the inner stream key beside
  it, not encrypted, so that payload is as good as the values in it.
  The buffers that decompress an attachment are plain too.

## Sealed values

`sealed/` is a crate of its own, `sealed-values`. It keeps a secret
encrypted in ordinary memory and does all work on it in locked memory: the
key, the state of the cipher and the opened value are never outside it.
WebAssembly and a few other targets cannot do that. There the values are
still encrypted, but keys and opened values are in ordinary memory, wiped
after use. The crate's documentation has the list, and says what this
protects against.

The crate has all the fork's unsafe code outside tests. Its `Sealed values`
workflow runs the tests on each system it supports, looks for secrets in the
process's own memory, and on Linux looks at memory after every instruction.
`keepass` does not use it yet, apart from the `zeroize` features it turns on.

## Timestamps: jiff, not chrono

Every public timestamp is a `jiff::civil::DateTime` here, where upstream
uses chrono's `NaiveDateTime`. RustSec marks chrono unmaintained
(RUSTSEC-2026-0543). The change is a single commit,
`feat!: replace chrono with jiff`, that touches no fork-only file and
applies to upstream's master as of 26cb076. Drop this section if
upstream moves off chrono.
