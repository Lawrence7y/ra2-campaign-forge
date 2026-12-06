# R308 Card B -- SUMMARY (executor, hy4, one streaming pass)

## Verdict

H2 -- writes are heterogeneous / unattributable under a strict, demonstrable
object-pointer provenance rule; no single concrete field meaning for +0x10 is
supported statically.

Only ONE +0x10 write in the whole TSV can be proven to use a base register
that is demonstrably an object pointer from the 0xb78bc4 publication table:

- 0x7d2e4e or dword ptr [edi + 0x10], 0xffffffff
  - base edi = [esi + eax] where eax was loaded from [0xb78bc4]
  - value category: immediate (0xffffffff)
  - context: part of a reset sequence writing fields +4, +0xc, +8, +0, +0x1c
  - the immediate 0xffffffff is consistent with a "no target / clear" marker,
    but a single observation cannot establish a dominant pattern.

The H1 threshold applied by evidence.py is: ATTRIBUTABLE >= 3 and
DOMINANT_CATEGORY_COUNT * 3 >= ATTRIBUTABLE * 2. With ATTRIBUTABLE=1 the
threshold is not met, so H2 is chosen strictly from the output.

## Hashes and row count

All three hashes and the row count matched the card expectations:

- insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, rows 1392706
- gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000
- symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688

## Counts

- disp 0x10 memory-DEST writes, plausible object-pointer base: 2002
- attributable (strict last-def provenance): 1
- unattributable: 2001
- disp 0x11 memory-DEST writes (negative control): 116, not in 0x10 histogram
- value histogram (attributable): immediate=1

"Plausible base" means eax/ebx/ecx/edx/esi/edi with no scaled index. Reads such
as push [reg+0x10], call [reg+0x10], div [reg+0x10] were excluded as
non-writes.

## Per-write table (attributable)

| addr | bytes | insn | base | source | category | provenance |
|---|---|---|---|---|---|---|
| 0x7d2e4e | 834f10ff | or dword ptr [edi+0x10], 0xffffffff | edi | 0xffffffff | immediate | edi=[esi+eax], eax=[0xb78bc4] |

Full previous-five / next-five instruction listings for this write are in
result.txt. The complete unattributable list (2001 rows) is also in result.txt.

## Controls

Positive control -- publication loop found at 0x7cb397..0x7cb3ab:

- 0x7cb397 mov edx, [0xb78bc4]
- 0x7cb39d mov [ecx+edx], eax
- 0x7cb3a0 add eax, 0x20
- 0x7cb3a3 add ecx, 4
- 0x7cb3a6 cmp eax, 0x87c1d0
- 0x7cb3ab jl 0x7cb397
- iterations: (0x87c1d0 - 0x87bf50) / 0x20 = 20

Negative control -- disp 0x11 writes: 116 rows present in the single pass,
kept in a separate branch and explicitly not included in the 0x10 histogram.

PE byte anchor -- 0x7d2e4e: file offset 0x3d2e4e, 24 bytes
83 4f 10 ff 89 5f 04 89 5f 0c 89 5f 08 89 1f 89 5f 1c 6a 02 e8 ef ab ff,
TSV bytes 834f10ff, confirm MATCH.

## Artifacts

- evidence.py -- one streaming TSV pass + bounded PE reads
- result.txt -- full output, LF only, zero CR, zero backticks
- SUMMARY_B.md -- this file

## Turn count

Actual turns used by this executor: 34 (including probe/window scans and
iterations of the attribution rule). Delivered early once reproducible.
