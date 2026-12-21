# grep-find-unicode-wrapper tests

Comprehensive test + fuzz + formal verification for **grep-find-unicode-wrapper**
-- the helper-scripts bash wrapper around `grep` that scans **files** for
suspicious content and lists the files that contain any. It is grep-like: exit
`0` if a match was found, exit `1` if not, and it fails loud (grep's error code,
e.g. `2`) on a grep error such as an unreadable path. Matching files are printed
one path per line, sorted `-u` and routed through `stcat` (the stdin counterpart
of `stecho`) so a filename that itself contains Unicode or a control byte cannot
smuggle anything to the terminal.

## What counts as suspicious

A **single** `grep -P` byte class (`LC_ALL=C`, so the scan is byte-oriented):

```
[^\x09\x0A\x20-\x7E]
```

A file matches iff it contains any byte that is **not** printable ASCII
(`0x20..0x7E`) and **not** tab (`0x09`) / newline (`0x0A`). That negated class
covers both suspicious groups in one pass:

1. every non-ASCII byte (`0x80..0xFF`) -- which includes the bidi Trojan-Source
   control set (RHSB-2021-007), whose UTF-8 encodings are all `>= 0x80`;
2. the ASCII control bytes `[\x00-\x08 \x0B-\x1F \x7F]` (C0 minus tab/newline,
   plus DEL / NUL) -- the ones a non-ASCII check cannot see.

A single pass is deliberate: argv is passed through to `grep` untouched, so `-r`,
`--include`, `-` and stdin behave exactly as with plain `grep`, with no tempfile
and no multi-pass pipe-drain to reason about.

Unlike its sibling `unicode-show`, this wrapper does **not** flag trailing
whitespace or a missing final newline -- only the byte class above.

## Checks

- **[D] detection**: a hostile corpus (bidi set, zero-width, BOM, homoglyph,
  combining, C1, CJK, emoji, accented, and C0 control / NUL / DEL) each makes the
  wrapper exit `0` and list the file.
- **[C] control-isolation**: a file whose only suspicious content is an ASCII
  control byte (no non-ASCII at all) still exits `0` -- proving the byte class
  catches C0 / DEL, not merely non-ASCII.
- **[B] benign**: a pure printable-ASCII file (including tabs, and even trailing
  whitespace, which this tool does not flag) exits `1` with no output, so [D] is
  non-vacuous.
- **[M] multi-file**: given clean + dirty files, only the dirty ones are listed,
  sorted and de-duplicated.
- **[P] self-safety**: a filename that itself contains suspicious Unicode is
  sanitised by `stcat` -- the wrapper's stdout stays pure ASCII.
- **[E] errors**: a nonexistent path fails loud (exit `2`), not a silent
  "no match".
- **[K] stdin** (and the **[A]** / **[M]** stdin operands): the single `grep`
  reads piped stdin directly; a control-only or `NUL`-only stdin matches and
  exits `0`, labelled `(standard input)`. A `-` operand names stdin (a `--` only
  ends options); beside a real file path, both stdin and that path are scanned.
- **[F] fuzz**: random byte files are checked against an independent byte-level
  oracle (matches iff any non-clean byte is present) -- the exit code must agree
  exactly, and the output must stay pure ASCII.
- **[V] formal verification** (`grep-find-unicode-wrapper-tests-verify`): a Z3 SMT
  proof that the byte class **parsed from the real wrapper source** denotes
  exactly the clean set `{tab, newline} u [0x20..0x7E]`, cross-checked by running
  the **real wrapper over all 256 byte values**, with canaries so a green run has
  teeth. See `verify_grep_find_unicode_wrapper_formal.py`.

No root, no network. The test source is ASCII-only: every suspicious character is
written as a Python escape and encoded to real UTF-8 bytes at runtime.

## Running

```
grep-find-unicode-wrapper-tests                  # corpus + semantics + fuzz
grep-find-unicode-wrapper-tests --iterations 1000 --seed 7
grep-find-unicode-wrapper-tests-fuzz             # heavy fuzz sweep
grep-find-unicode-wrapper-tests-verify           # Z3 + exhaustive formal proof

# test a checkout instead of the installed tool
GREP_FIND_UNICODE_WRAPPER_REPO=/path/to/helper-scripts grep-find-unicode-wrapper-tests
```

The wrapper is resolved from `GREP_FIND_UNICODE_WRAPPER_REPO` (a helper-scripts
checkout, whose `usr/bin` is put on `PATH` so its `stcat` is used) else the
installed `/usr/bin/grep-find-unicode-wrapper`. The formal-verification lane needs
`python3-z3`; a missing z3 is a hard failure there, never a silent skip.
