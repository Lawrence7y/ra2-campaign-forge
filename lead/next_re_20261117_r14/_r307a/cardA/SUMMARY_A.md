# R307A Card A - Summary

## Verdict: H2

The three R301 counts are not reconcilable under the literal card predicates, and no destination family shows the proposed strict-body protocol. The zero-hit negative claim on 0x87bf50..0x87c1d0 survives.

## Exact counts (single streaming pass, one evidence run)

- P1 decoded C7 dword-immediate-to-absolute-memory writers, destination VA 0x800000..0x900000: 542. This maps exactly to the lead count 542.
- P2 P1 plus destination VA minus image base inside a valid PE section raw span, literal RVA in [VirtualAddress, VirtualAddress+SizeOfRawData): 372. Alternate interpretations: VA in section virtual span 542, VA in raw-backed span 186. None equals 502.
- P3 raw byte pattern c7 05 over all sections: 1973. Restricted to destination in 0x800000..0x900000: 544; with 4-byte alignment: 542. None equals 503.
- Auditor 502 and raw 503 remain unexplained by the stated predicates; the result does not assert a mapping for them.
- Zero-hit range 0x87bf50..0x87c1d0 P1 rows: 0.

## Destination and immediate histograms

Top aligned 0x100 destination blocks: 0x81ca00 42, 0x81c900 40, 0x81cb00 38, 0x880900 29, 0x8b4100 27, 0x884d00 14, 0x87e700 13, 0x87e800 13, 0x87f600 13, 0x8b3f00 11, 0x87f700 10, 0x8b3d00 10, 0x887000 9, 0x887200 9, 0x887300 9, 0x887100 8, 0x88a000 8, 0x89c400 8, 0x841f00 8, 0x89de00 7.

Top immediate 0x10000 blocks: 0x0 332, 0x7e0000 104, 0xffff0000 49, 0xbff00000 14, 0x3ff00000 13, 0x820000 12, 0x870000 10, 0x7c0000 4, 0x400000 2, 0x480000 1, 0x10000 1.

Exact destinations occurring at least 4 times: 0x8809a0 15, 0x880994 9, 0x8316a4 7, 0x89c4d0 6, 0x87f8f4 5, 0x87f690 4, 0x8b3cd0 4. Full immediate and source-address lists are in result.txt under GE4 records.

## Top-5 family bodies and synchronization global

Families by exact destination: 0x8809a0 (15 sources), 0x880994 (9), 0x8316a4 (7), 0x89c4d0 (6), 0x87f8f4 (5). Every ret-bounded body from the nearest preceding ret through the first following ret, capped at 256 instructions, is emitted in result.txt under STRICT_BODIES.

- Bodies containing operand token 87c2a8: 0 of 15, 0 of 9, 0 of 7, 0 of 6, 0 of 5.
- Short bodies containing pointer-range immediates: 0 in every top-5 family.
- Globally, 87c2a8 appears in only 4 TSV rows, clustered at 0x7cd991..0x7cda5c, outside all top-5 family bodies.
- No class identity is claimed: symbols.json lists 988 classes, and vfunc matches against the top-5 destinations are 0.

## PE anchors

All 10 anchors (top-5 destinations and top-5 source addresses 0x434afe, 0x434b33, 0x4354f0, 0x43551d, 0x43554b) returned 32 bytes, and file offset equals VA minus 0x400000 for all. Destination anchors: 0x8809a0 at 0x4809a0 (.rsrc), 0x880994 at 0x480994 (.rsrc), 0x8316a4 at 0x4316a4 (.data), 0x89c4d0 at 0x49c4d0 (beyond section raw spans), 0x87f8f4 at 0x47f8f4 (.rsrc). Source anchors all lie in .text. Hex bytes are in result.txt under ANCHOR32.

## Controls

- Positive control known store 7cb365 a3c48bb700 mov dword ptr [0xb78bc4], eax: FOUND.
- Positive control PE anchor 32-byte reads: 10 of 10.
- Positive control symbols.json parse: OK.
- Negative control fake destination 0xb78bc5: 0 P1 rows and 0 all-C705 rows.
- Negative control fake byte pattern c7 06: 2031 (actual, not zero).
- Result file: 0 CR, 0 backticks.

## Hashes

- TSV: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- PE: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- Symbols: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
- Corpus rows: 1392706

## Turn count

Requested 80 turns. Actual executor turns used: approximately 16 (13 exploratory Bash passes, 3 edits/writes, 1 final evidence run and verification). No gamemd.exe launch, no whole-text detail disassembly, no writes outside the assigned cardA directory.
