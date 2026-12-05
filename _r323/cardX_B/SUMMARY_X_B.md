# R323X Card B - SUMMARY (executor hy4)

## VERDICT

H2: no absolute dword ptr indirect site in the band reads a static memory cell whose raw LE32 bytes or symbols mapping name matches a constructor peer or parent constructor. All 1460 absolute indirect dispatches in the band are unresolvable to 0x665fe8, 0x66607d, 0x477be0 or 0x477db0 by static bytes and symbols.

Scope: static evidence only. No runtime execution-order claim, no object identity beyond symbols mapping, no dynamic inference. gamemd.exe was not launched.

## Exact counts

- Corpus rows: 1392706 (matches expected).
- Instruction-address-in-band call/jmp rows: 0. The band 0x7e1100-0x7e1400 lies in PE .rdata, a non-executable section, so no instruction addresses fall there. All indirect call/jmp rows whose absolute operand cell VA lies in the band: 1460, across 190 distinct cell VAs.
- Indirect call/jmp rows corpus-wide: 110596 (call 94776, jmp 15820).
- Raw LE32 cell-value equalities to targets: 0. Equalities to fake controls: 0.
- 32-byte anchors with any target or fake dword: 0 of 190.
- symbols.json classes overlapping any observed cell VA: 0 of 988 (checked vtable_va, col_va, type_descriptor_va, vtable slots and vfuncs).

## PE anchors (representative, all LF and no backticks)

- Cell 0x7e1100, file offset 0x3e1100, read count 2: dwords 0x40fcc8, 0x40fcda, 0x40fce6, 0x40fcfa, 0x40fd04, 0x40fd1a, 0x40fd2c, 0x40fd3c. No target/fake hit.
- Cell 0x7e11c8, offset 0x3e11c8, read count 102: dwords 0x40f990, 0x40f978, 0x40f962, 0x40f948, 0x40f92c, 0x40f916, 0x40f908, 0x40f8f0. No target/fake hit.
- Cell 0x7e1200, offset 0x3e1200, read count 72: dwords 0x40f868, 0x40f856, 0x40f844, 0x40f834, 0x40fb04, 0x40fb22, 0x40fb12, 0x40face. No target/fake hit.
- Cell 0x7e1208, offset 0x3e1208, read count 15: dwords 0x40f844, 0x40f834, 0x40fb04, 0x40fb22, 0x40fb12, 0x40face, 0x40faf4, 0x40fae6. No target/fake hit.
- Cell 0x7e1400, offset 0x3e1400, read count 3: dwords 0x4102a2, 0x4102b8, 0x4102c2, 0x4102d6, 0x4105e0, 0x4105ce, 0x4105ba, 0x4105aa. No target/fake hit.

All 190 full 32-byte anchors are in result.txt under ITEM 3.

## Controls

- Positive controls: insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688, row count 1392706, image base 0x400000. All match.
- Negative controls: fake control VAs 0x665fe9, 0x66607e, 0x477be1, 0x477db1 produced zero LE32 equalities; instruction-address-band rows zero; no symbols class/vfunc overlaps.
- Output hygiene: result.txt 193450 bytes, 1694 lines, zero CR, zero backtick. evidence.py zero CR, zero backtick.

## Files

- _r323/cardX_B/evidence.py
- _r323/cardX_B/result.txt
- _r323/cardX_B/SUMMARY_X_B.md

Turns: requested budget 80; runtime turn count was not exposed to the executor, so actual is not reported. Work performed: one probe phase, one script write, one definitive evidence run, one summary write.
