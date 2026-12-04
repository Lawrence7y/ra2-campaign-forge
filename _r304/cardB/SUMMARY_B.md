# R304 Card B Summary

Verdict: H2

H2 statement: all six store bodies have zero decoded direct edges and any apparent reachability is fallthrough only. This verdict is taken solely from the emitted result file. It makes no claim about runtime dispatch, vtable installation success or object identity.

## Corpus and method

- Streaming TSV pass: one pass over all 1392706 rows; first address 0x401000, last 0x7e038c; non-hex address count 0, non-monotonic count 0.
- Decoded E8/E9 rows: 71545. All 71538 rows with full displacement bytes cross-check with the decoded operand column: 0 mismatches. 7 rows have truncated byte strings and take the target from the decoded operand column.
- Census scope: all decoded E8/E9 rows, 8538 distinct targets. Strict rel32 target computation uses address plus instruction length plus little-endian signed displacement.
- Ret-bounded body extraction: bounded PE seeks for anchors, bounded decoded-row window for body rows; no gamemd.exe launch; no whole-text detail disassembly.

## Exact rel32 census counts

Every checked target has count 0:

- Stores: 0x410174 0, 0x41017b 0, 0x4101c2 0, 0x4101c9 0, 0x5be9bd 0, 0x6cfe3c 0
- Fake controls: 0x410175 0, 0x5be9be 0, 0x6cfe3d 0
- Function starts: 0x410167 0, 0x4101b7 0, 0x5be9a5 0, 0x6cfe1a 0

## Ret-bounded bodies

| Store | Function start | Ret end | Instructions | Byte length | Ret opcode |
|---|---|---|---|---|---|
| 0x410174 | 0x410167 | 0x4101b6 | 25 | 80 | c3 |
| 0x41017b | 0x410167 | 0x4101b6 | 25 | 80 | c3 |
| 0x4101c2 | 0x4101b7 | 0x4101eb | 17 | 55 | c20400 (ret 4) |
| 0x4101c9 | 0x4101b7 | 0x4101eb | 17 | 55 | c20400 (ret 4) |
| 0x5be9bd | 0x5be9a5 | 0x5be9da | 20 | 54 | c20400 (ret 4) |
| 0x6cfe3c | 0x6cfe1a | 0x6d024d | 395 | 1076 | c3 |

The 0x5be9bd body has decoded span 56 bytes versus 54 instruction bytes, accounted for by omitted padding bytes; row gaps 0. All other bodies have decoded span equal to instruction byte length and row gaps 0.

## Fallthrough versus direct edge

- 0x410174 and 0x41017b bodies: 0 E8/E9 rows inside; fallthrough only.
- 0x4101c2 and 0x4101c9 bodies: 0 E8/E9 rows inside; fallthrough only.
- 0x5be9bd body: one call at 0x5be9b8, bytes e863650e00, decoded target 0x6a4f20. Outside the body; direct edges into body 0. The store is reached from the prior decoded row by fallthrough.
- 0x6cfe3c body: three calls at 0x6cfe2b target 0x6a4e60, 0x6cfe42 target 0x4a2350 and 0x6d0241 target 0x637060. All outside the body; direct edges into body 0. The store is reached from the prior decoded row by fallthrough.
- All six bodies: in-edge to store NO, in-edge to function start NO, verdict fallthrough_only.

## PE byte anchors

All six store-byte prefixes match between PE bytes and TSV row bytes:

- 0x410174: c74008bc1f7e00, PE16 c74008bc1f7e00c7400cb41f7e008948
- 0x41017b: c7400cb41f7e00, PE16 c7400cb41f7e0089481889481c884820
- 0x4101c2: c74008bc1f7e00, PE16 c74008bc1f7e00c7400cb41f7e00c700
- 0x4101c9: c7400cb41f7e00, PE16 c7400cb41f7e00c700501f7e00c74004
- 0x5be9bd: c78618550000bc1f7e00, PE16 c78618550000bc1f7e00c706b4df7e00
- 0x6cfe3c: c707bc1f7e00, PE16 c707bc1f7e00e80925ddffa184eda800

## Controls

- Positive: store rows present 6, store byte matches 6, PE prefix matches 6.
- Negative: fake targets with zero decoded direct edges 3.
- Result text: 655 LF lines, 0 CR, 0 backticks.

## Hashes

- TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- evidence.py sha256: 9c5323864262ebe205819c4adc3fcd614620940632be4ccf9e2d79cee552f979
- result.txt sha256: 64f2623bd31fd81106ed82f51d0f1be084ab0b92a93c4a577decfe9ea9f8fd62

Requested versus actual turn count: requested 80 turns; actual assistant turns used at summary time: 12.
