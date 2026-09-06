# bndb-rs

Read Binary Ninja `.bndb` analysis databases without Binary Ninja.

A `.bndb` is a SQLite database. Its snapshots form a DAG; each snapshot carries
a manifest of named fields (`Mapped/symbols`, `Mapped/func_thumb2_1a4/data`, …)
whose values are content addressed by XXH128 and shared between snapshots.
Every value is a 4-byte little endian header plus a payload: with bit 31 set
the payload is stored verbatim and the low bits are its length, otherwise the
header is the uncompressed size and the payload is LZF compressed. The
decompressed values are JSON.

The point of reading it directly is that some Binary Ninja licences do not
allow headless use, so anything scripted would otherwise have to run in the
GUI, by hand. Everything here runs from the command line.

## CLI

```
bndb info      example.bndb          # version, original file, snapshot, counts
bndb symbols   example.bndb          # every symbol, user ones marked
bndb functions example.bndb          # every function, sorted by address
bndb data-vars example.bndb          # every typed region of the address space
bndb types     example.bndb          # every named type: structs, enums, typedefs
bndb symtab    example.bndb          # functions and data in one table, with sizes,
                                     #   callers, references and prototypes
bndb comments  example.bndb          # every comment, unescaped
bndb xrefs     example.bndb 20001000 # what calls or references an address
bndb image     example.bndb -o fw.bin # the original file, out of the database
bndb snapshots example.bndb          # the snapshot history, dated
bndb diff      example.bndb --from 10 --to 12 # what changed between two
bndb fields    example.bndb          # field names of the snapshot
bndb cat       example.bndb Mapped/comments
```

`--json` on the listing commands, `-s/--snapshot` to read an older snapshot,
`-V/--view` to pick a view other than the analysed one.

### `symtab`, and what it is for

One row per symbol across both halves of the address space, carrying the facts
an export needs and no single stored field holds:

| column | meaning |
|---|---|
| `size` | a function's code bytes; a variable's width |
| `extent` | a function's `last block end - start`, so it also spans the gaps *between* its ranges — where its literal pools and `tbb` tables live. Carving wants this; counting instructions wants `size`. |
| `callers` | distinct functions with a **call site** on this address |
| `referrers` | distinct functions with **any** reference to it — the right question for a global |
| `annotated` | whether the signature carries human meaning rather than inference |

`callers` and `referrers` are separate because Binary Ninja keeps them
separate: a function branched to but never called appears in one and not the
other. `Function.callers` is the first, `get_code_refs` is the second.

`annotated` exists because there is no stored "the user set this" flag — a
function's `data/type_info` is written for two thirds of the functions in a
real database whether or not anyone touched them. What does answer the question
is whether the prototype *reaches a type registered in the view*, or names a
parameter something other than `argN`. Both take a person.

### `diff`

Fields are content addressed, so two snapshots differ in exactly the fields
whose hashes differ, and a diff over a long snapshot history is cheap. Snapshot
names carry the wall clock time Binary Ninja took them, so the history is
dated and "what did that session actually change" is a question the file can
answer:

```
$ bndb diff example.bndb --from 10 --to 12
snapshot 10 -> 12 in Mapped
fields changed: 37
renamed: 2
  0x08001008  sub_8001008  ->  parse_header
  ...
```

## Library

```rust
let db = bndb_rs::Bndb::open("example.bndb")?;
let snapshot = db.current_snapshot()?;
for sym in db.symbols(snapshot, "Mapped")? {
    println!("{:#x} {}", sym.addr, sym.full);
}
```

## Six things about the format that will otherwise bite

**Addresses in a snapshot are relative to the image base.** A symbol Binary
Ninja shows at `0x0800124c` is stored as `0x124c`; the base lives in the loader
settings (`Raw/bvt_settings`, `loader.imageBase`) and is reported by `bndb
info`. This crate adds it back in, so every address it returns is the one
Binary Ninja shows. The analysis cache below is the exception — its addresses
are already absolute.

**Basic blocks and cross references are not in the snapshot.** They are
analysis output and live in the `analysis_cache` table, which covers *only* the
snapshot the database was last saved at. Reading them for any other snapshot is
refused rather than approximated, because names from one snapshot beside
analysis from another looks right and is not. `bndb info` reports which
snapshot the cache covers and which Binary Ninja build wrote it.

**Comments live in three places and are escaped twice.** The view's
`comments` field is one of them; a function's `data` field holds a `comment`
(the header comment) and a `comments` list (set on an address through the
function), and neither appears in the view's list. On a real database a
reader that knows only the first can miss a large share of them. Their text is put
through a byte-escaping pass *before* being serialised as JSON, so parsing the
JSON leaves literal `\n`, `\'` and `\xNN` sequences; `bndb comments` undoes
that, and it is not an edge case: any multi-line comment is affected.

**Data variables overlap, and only one of them is live.** Both the user list
and the auto list are stored in full, so an address can have several. Binary
Ninja shows one: a user variable replaces the auto one at the same address, an
auto variable starting strictly inside a user variable's extent is dead, and a
zero-width variable covers nothing — unless a user made it, in which case it is
still reported at its own address. All three rules are load-bearing on a real
database; `bndb symtab` and `Bndb::data_var_map` apply them.

**The database carries the original file.** `file_data` holds the bytes the
analysis describes, so a `.bndb` is self contained evidence and `bndb image`
recovers the capture, byte for byte.

**Nothing here sees unsaved work.** Everything comes off disk, so edits still
open in the GUI are invisible until the database is saved. A saved database is
also the only thing that refreshes the analysis cache.

## What is checked, and what that guards against

The `analysis_cache` layout is undocumented, so the parsers refuse anything
that does not fit exactly: fixed size records must divide the buffer, a call
site's target list must be a whole number of addresses and land exactly on the
next record, and a function's own entry address must be one of its cached basic
block starts. That last one is the useful one — it ties the cache to the
function it claims to describe and to the image base, so a reshaped record or a
mis-applied base fails loudly instead of yielding a plausible wrong size.

The layout has been read successfully from 12 databases written by four Binary
Ninja builds (5.0.7486, 5.1.8104, 5.2.8722, 5.3.9757) across thumb2, armv7,
x86 and x86-64 views: 57,652 functions, ~880k basic blocks, ~2.4M references,
no violations.

The derived columns are checked against a live Binary Ninja rather than
against themselves. Every `symtab` row of a real-world database matches what
in-GUI exporters produced: every function on `size`, `extent` and `callers`;
every data symbol on width, type and reference count; every human-set
prototype rendered character for character, with no false positives among the
inferred ones.
