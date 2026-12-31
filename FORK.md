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

## Upstream code with a counterpart here

With the feature `sealed`, some of upstream's code does not run: the fork has
its own reader, writer and values instead. A fix in upstream's reader does not
reach the fork's by a merge, and the merge has no conflict that would show it.
So a person has to look.

`fork/counterparts` lists each such file of upstream, the code here that does
the same work, and the version of upstream's file that somebody last read: the
hash of the file in the commit that `fork/upstream-base` names. It is not the
hash of the file in this branch, so the fork's own changes to it do not count.
`fork/check-counterparts.sh` fails when upstream's file has another hash now.
That can only happen when `fork/upstream-base` changes, which is part of taking
an upstream merge. The weekly run checks it too.

When it fails:

1. Read what upstream changed. The check prints a `git diff` command for each
   file.
2. If the change also belongs in the code listed next to it, make it there, in
   the same pull request, with a test. If not, say why in the commit message.
   An example is a change to a function that both builds use.
3. Put the new hash, which the check prints, in `fork/counterparts`.

Add a line when the fork takes over the work of another upstream file.

## Tracking upstream

The `Upstream Merge` workflow runs every week. It merges `upstream/master`
into `kin` on the runner. Then it runs the interface check and the counterpart
check against the new base, the tests with and without the feature `sealed`,
the comparison with upstream's code, and each fuzz target for three minutes.
The run fails when the merge conflicts or when one of these fails. After a merge
without conflicts, all of them run, whatever the others say. It pushes nothing.
To take a new upstream:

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
5. Run `sh fork/check-counterparts.sh`, and do what "Upstream code with a
   counterpart here" says for each file it names.
6. Read the rest of what upstream changed for secrets that it leaves in memory
   that is freed. See "What no test finds", below.
7. Run the tests, with `cargo test --all-features` and with
   `cargo test --features "$(sh fork/features.sh)"`, which leaves `sealed` out.
   Then open a pull request to `kin`.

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

The feature `sealed` turns on what the fork adds: protected values that stay
encrypted in memory, a KDBX4 file that is decrypted and encrypted in locked
memory, a key to keep between opens and saves, and an open that can be
stopped.

Without the feature, this crate is upstream's, with upstream's names and
types, and the few fixes that the sections below list. It wipes what upstream
wipes, and no more. The code that the feature replaces stays in upstream's
files, behind `#[cfg(not(feature = "sealed"))]`. So most merges of upstream
have no conflict there, and `tests/same_as_upstream.rs` can compare the two.
For that, the package in `upstream/` builds this crate a second time, without
the feature.

The fork's code is in these files:

```
src/sealed/                      the values, their accessors, keys, cancelling
src/format/kdbx4/sealed.rs       the KDBX4 reader and writer
src/format/xml_db/deferred.rs    reads and writes the XML
src/variant.rs                   names that differ between the builds
sealed/                          the crate `sealed-values`, with all the unsafe code
upstream/                        this crate without the feature, for tests alone
fuzz/                            compares `sealed-values` with upstream's code on any input
```

The feature only adds protection. Cargo builds a package once, with every
feature that anything in the program asks for, so another crate can turn
`sealed` on but not off. The names differ where the types do: a program
written for one build does not compile against the other by mistake.
`Entry::get` exists only without the feature, and `Entry::reveal` only with
it.

The default build does not have the feature. A program that must not build
without it says so in one line, because `PROTECTION` exists only with it:

```rust
const _: () = assert!(keepass::PROTECTION.is_locked());
```

This also fails for a target where the values are encrypted but not locked,
such as WebAssembly. A program for those writes `const _: keepass::Protection
= keepass::PROTECTION;`.

### What no test finds

The build with the feature still runs much of upstream's code. A test looks in
freed memory for the secrets of the paths that it runs, and only for those
(`tests/no_plain_copies.rs`). None finds a new place where upstream's code
drops a buffer with plaintext in it, on a path that no test takes. So whoever
merges upstream reads the change for that: a `Vec` or `String` that grows, an
early return, a clone, a `to_vec`. The KDB and KDBX3 readers, the key files
and the XML types matter most. Both builds use them, so upstream's changes to
them reach the feature `sealed` at once.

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

- **`src/sealed/transformed_key.rs`** (new): `TransformedKey`, a 32-byte
  newtype. The bytes live in `shrouded` secure memory (mlock, guard pages,
  `MADV_DONTDUMP`, zeroize-on-drop). No `Clone`, no `Display`.
- **`Database::open_capturing_key`** (`src/sealed/database.rs`): a normal open
  that, for KDBX4, also returns the `TransformedKey` it derived (`None` for
  KDBX3/KDB).
- **`Database::open_with_transformed_key`** (`src/sealed/database.rs`): open a
  KDBX4 database from a supplied `TransformedKey`, skipping the KDF. The key
  is combined with the file's master seed and verified by the header HMAC, so
  a stale/wrong key fails and never decrypts (fails closed).
- **`Database::save_capturing_key`** (`src/sealed/database.rs`): like `save`,
  returning the transformed key derived under the freshly-rotated KDF seed.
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

Parsing no longer panics on a header field shorter than the number it holds, a
length that overflows `usize` on 32-bit targets, a KDB payload with too much
padding, a Base64 timestamp under 8 bytes, or an entry history whose versions
carry other UUIDs. Each now gives an error. `tests/malformed_headers.rs` opens
a fixture truncated at every length and with single header bytes changed.
These fixes suit upstream and touch no fork-only file. Upstream now refuses
the short Base64 timestamp too; the other fixes are still the fork's alone.

Test credentials are not written in source: the fixtures' passwords are in
`tests/resources/passwords.txt`, read through `tests/common/mod.rs` and
`src/test_credentials.rs`, and tests that make a database draw a random
password.

- **`Database::get_kdf_config`** (`src/sealed/database.rs`): read the KDF
  parameters from a header without a key and without running the KDF, so a
  caller can refuse a file whose KDF would cost too much. It needs the feature
  `sealed`.

## Cancellable open with a transformed key

This needs the feature `sealed` too.

- **`Database::open_with_transformed_key_cancellable`**
  (`src/sealed/database.rs`): `open_with_transformed_key` with a `proceed:
  &dyn Fn() -> bool` check. The open consults it at least once per megabyte of
  each stage that scales with the file: reading the source, checking the HMAC
  block stream (inside a block too, so one large block is checked in pieces),
  decrypting and decompressing, the XML parse (which reads through a reader
  that fails once `proceed` says stop), and wiping the XML. Once `proceed`
  returns false the open stops at that point and fails with the new
  `DatabaseOpenError::Cancelled`. A caller uses it to drop an open whose
  reason went away mid-way, such as a password manager that locks while a save
  reads its file back.
- **`src/sealed/cancel.rs`** (new): the `Cancel` check, the chunk size, the
  reader the XML parse reads through, and a chunked wipe.
- **The KDBX4 open** (`src/format/kdbx4/sealed.rs`) checks and decrypts with
  the crate for sealed values, which takes a `proceed` check of its own. All
  opens of a KDBX4 file run the same code, most with a check that never
  cancels.
- **Wiping**: every KDBX4 open zeroes the decrypted XML on every exit. What
  else is in the payload never comes to ordinary memory, except attachments
  that the file does not mark protected. They move into the `Database`.

Largest work between two consultations, measured in release on a database with
a 64 MiB attachment (`longest_gap_between_consultations`): about 4 to 6 ms, a
megabyte of HMAC-SHA-256. After the last consultation the parsed XML becomes a
`Database` (about 5 ms for 200 entries; it grows with the entries, not with
attachments). Tests: `tests/cancel_open.rs`.

## Protected values stay out of the XML document

This needs the feature `sealed` too.

Protected values share one key stream in document order, and serde does not
keep that order. So a pass over the XML finds them before serde reads it.
Upstream's pass (`src/format/xml_db/protected.rs`) decrypts them there and
writes the results back into the document, which puts every password of the
database into one plain buffer and then into the strings of quick-xml and
serde.

Here the pass writes a token in place of each value, and keeps the values in a
list (`src/format/xml_db/deferred.rs`, new). They stay encrypted as the file
has them: each notes where in the key stream it starts. serde reads only
tokens. A token can be longer than its value, so the copy of the document is
sized before it is made, and it is zeroed on drop: the notes and other
ordinary text do not stay in freed memory through it. An entry's string and an
attachment in `Meta/Binaries` then take their value from the list. Each
document's tokens hold a random number, so text in a file cannot name a value.

Any other element marked `Protected` has no protected type in the `Database`.
Its value reads as before, as Base64 text in an ordinary string. The document
holds an XML entity for it, which the deserializer resolves.

`tests/no_plain_copies.rs` opens a database under an allocator that records
every block as it is freed, and looks there for the protected values, the
document and the inner stream key.

The inner stream key opens every protected value. It sits in a KDBX4 file's
decrypted payload, next to the XML that holds them. The crate for sealed
values takes the payload apart in locked memory, and gives out the key and the
protected attachments sealed.

A KDBX3 file is decrypted in ordinary memory. Its header has the inner stream
key beside the payload, not encrypted, so that payload is as good as the
values in it. A KDB file has no key stream at all. The buffers for both are
zeroed on drop. `src/sealed/wiping.rs` (new) decompresses into a buffer whose
old block is zeroed too when it grows. A gzip stream is reset before it is
dropped, since miniz_oxide zeroes its window on a reset and not on a drop.
That holds for `flate2`'s default backend. A build that turns on another one,
such as zlib-rs, may keep it. The outer ciphers zero their state on drop,
through the `zeroize` features of `aes`, `cbc` and `twofish`.
`sealed/Cargo.toml` turns them on, and `src/sealed/zeroed.rs` does not compile
without them.

## Derived keys

Every key on the way from the password to the file opens the file, and so does
the hash of the password. Up to the transformed key they are in ordinary
memory. The parts of a key file, and the secret of a challenge, go through
buffers that are zeroed, in both builds: `src/variant.rs` has the functions
that read and decode them. With the feature, the transformed key of a KDBX4
file goes to locked memory, and every key after it is there from the start.

The hash and HMAC crates copy a key into their stack frames.
`wipe_stack_after` in `src/sealed/wiping.rs` runs the KDF, and the whole open
of a KDB or KDBX3 file, and then zeroes the stack below it. That covers the
keys in those functions as well. The depth is measured: under 8 KiB in a
release build, and over 100 in a debug build, where Argon2 has large frames. A
build with neither optimization nor debug assertions gets the release depth,
which is too little for Argon2 there.

`tests/no_plain_copies.rs` searches freed memory and the used stack for every
one of these keys, after a KDBX4 save, an open and an open that fails.

What still leaves a copy in freed memory: Argon2's working memory, which
`rust-argon2` does not zero. The last blocks give the transformed key.

## Sealed values

`sealed/` is a crate of its own, `sealed-values`. It keeps a secret encrypted
in ordinary memory and does all work on it in locked memory: the key, the
state of the cipher and the opened value are never outside it. WebAssembly and
a few other targets cannot do that. There the values are still encrypted, but
keys and opened values are in ordinary memory, wiped after use. The crate's
documentation has the list, and says what this protects against.

`Value::Protected` holds such a secret, for a field and for an attachment
alike, where upstream has the plain text in a `SecretBox`. Opening or making
one needs locked memory and can fail, so these have names of their own
(`src/sealed/accessors.rs` and `src/sealed/value.rs`, new):

- `Value::reveal`, `Entry::reveal`, `Entry::reveal_password` and its relatives
  are for upstream's `get`, `get_password` and so on. They return a `Result`
  with a `Revealed`, which borrows an unprotected value and holds a protected
  one in locked memory until it is dropped. `Value` is not a pointer to its
  contents.
- `Value::seal` and `Entry::protect` are for `protected` and `set_protected`,
  and `GroupRef::find_entry` is for `entry_by_name`. They return a `Result`.
- `Value::plain` reads a value only if it is not protected. `Value::len` opens
  nothing.
- `==` cannot report an error, and then says that two values differ.
  `Value::is_same` reports it. A merge compares with that.
- A protected text that is not UTF-8 keeps its bytes. It still reads with
  replacement characters, and a save writes back what was in the file.

`tests/common/upstream_names.rs` (new) puts upstream's names on these values,
so that upstream's own tests run with the feature as they are. It is for tests
alone: it leaks what it opens.

`src/sealed/mod.rs` (new) is what the parsers and the writer use of the crate.

The crate also reads and writes all of a KDBX4 file but its header and its
XML. The keys of the file, and all of its payload but the XML and the
attachments that are not protected, stay in locked memory. An open or a save
fails with `SecureMemory` when it cannot lock enough, unless the program
allows ordinary memory. An open of a compressed file takes the most, about 96
kB. A damaged inner header is `Kdbx4InnerHeaderError::Invalid`, since the
crate does not say what is wrong with it.

A save does not compress protected attachments, since the compressor needs
more memory than some processes may lock. A file with such attachments can be
larger than upstream's. A save writes nothing before all of the file is ready.
A database set to `InnerCipherConfig::Plain` has its protected values in the
clear in the XML of a new file, which is then in ordinary memory. The XML is
wiped after use, but not each copy that the XML writer makes.

A `TransformedKey` is in locked memory or is an error too, with the same
exception.

A program can choose to go on where memory cannot be locked, by a call to
`keepass::allow_ordinary_memory` at its start. Then what was refused locked
memory uses ordinary memory, and wipes it after use. `keepass::protection`
says if that has happened so far. It can happen long after the start, so a
program that warns its user asks after each open and save.
`keepass::PROTECTION` is the best the build can do. All of these come from the
crate, so that a program need not depend on it.

`tests/refused_memory.rs` (new) checks that refused memory is an error in
every one of these, and that none is left once the program allows ordinary
memory. `tests/low_lock_limit.rs` (new) does the same for a compressed file
and a limit of 64 kB.

The crate has all the fork's unsafe code outside tests. Its `Sealed values`
workflow runs the tests on each system it supports, looks for secrets in the
process's own memory, and on Linux looks at memory after every instruction.

## The same as upstream

`tests/same_as_upstream.rs` runs the build with the feature and the one
without it side by side, in one test program. Every KDBX4 file in
`tests/resources` has the same contents in both, and the same changes and
merges give the same values. So do files made with each choice of ciphers, KDF
and key file. Files that are cut off or changed at any place, with good and
with bad HMACs, get the same answer. The table `INTENDED` has the few errors
that differ, each with its reason. Both also save each database. Each reads
what the other wrote, and the two files are the same but for what is random or
has no order.

`fuzz/` has targets for cargo-fuzz. They give the same file to `sealed-values`
and to upstream's reader, and compare what the two return. One target writes a
file with the crate for both to read. `cargo test --release` there does the
same on made-up input, without a fuzzer.

One difference is upstream's fault, and the comparison allows it: after a
Twofish file, upstream's reader leaves the padding of the cipher at the end of
the payload. Upstream has fixed that since. `same_xml` and
`reads_into_padding` in `fuzz/src/lib.rs` go away with the merge that brings
the fix.

## Timestamps: jiff, not chrono

Every public timestamp is a `jiff::civil::DateTime` here, where upstream
uses chrono's `NaiveDateTime`. RustSec marks chrono unmaintained
(RUSTSEC-2026-0543). The change is a single commit,
`feat!: replace chrono with jiff`, that touches no fork-only file and
applies to upstream's master as of 26cb076. Drop this section if
upstream moves off chrono.
