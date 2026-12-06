# S392 R392 Card A — SUMMARY_A.md

- Turns used: 10 harness turns (recon, card read, script write, 5 script/run/fix passes, review, and this final verification pass).
- Static only: gamemd.exe was never launched.
- File sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (matches control).
- Positive controls: **MISMATCH at all three entries**. Card expected prologue bytes are not at the raw-file VAs; actual decoded prologues are recorded in result.json/evidence.txt. Per the card, no verdict is fabricated from the mismatched control strings; the H2/H3 labels below describe only the raw bytes actually found.
- Invariants: PASS; negative controls all passed (shifted VAs decode as non-branch data, 0xdeadbeef unmapped/0 raw hits, fabricated symbol 0 hits, all rel32 targets recomputed).

## Entry findings (raw static)

### 0x7d94c4 — H2 (MISMATCH)
- Direct rel32 callers (full .text, disasm_lite 64KB chunks): 2 — 0x7d5647@0x7d94c4 (disp 15992), 0x7d9679@0x7d94c4 (disp -442)
- Distinguishing: At 0x7d94c4 the decoded prologue indexes [0xb78a80 + eax*4] into a per-bit vector and calls FF /2 [0x7e1318] after pushing a negative constant; no mov reg,[reg+imm] then call [reg+idx] vtable pattern exists in the 128-byte window. The card positive-control bytes also mismatch the raw file at this VA, so the control gate is not PASS.

### 0x7d96a8 — H2 (MISMATCH)
- Direct rel32 callers (full .text, disasm_lite 64KB chunks): 4 — 0x7d2a9e@0x7d96a8 (disp 27653), 0x7d3101@0x7d96a8 (disp 26018), 0x7d7662@0x7d96a8 (disp 8257), 0x7d94ad@0x7d96a8 (disp 502)
- Distinguishing: Bounded prologue loads a slot/table pointer at 0x7d96f6 from [ebx*1+0x0] and reaches an FF /2 indirect call at 0x7d96fd via push [absolute 0x7e11e8]; this is not the H1 shared-vtable pattern (mov eax,[ecx+imm] followed by call [eax+idx]). The card positive-control bytes also mismatch the raw file at this VA, so the control gate is not PASS.

### 0x7d9707 — H2 (MISMATCH)
- Direct rel32 callers (full .text, disasm_lite 64KB chunks): 5 — 0x7d2aac@0x7d9707 (disp 27734), 0x7d3148@0x7d9707 (disp 26042), 0x7d570c@0x7d9707 (disp 16374), 0x7d7678@0x7d9707 (disp 8330), 0x7d969a@0x7d9707 (disp 104)
- Distinguishing: Bounded prologue loads a slot/table pointer at 0x7d9716 from [ecx*4+0xb78a80] and reaches an FF /2 indirect call at 0x7d9722 via push [absolute 0x7e11ec]; this is not the H1 shared-vtable pattern (mov eax,[ecx+imm] followed by call [eax+idx]). The card positive-control bytes also mismatch the raw file at this VA, so the control gate is not PASS.

## Cross-entry conclusion

- The raw prologues do **not** share one object-model/vtable pattern: 0x7d94c4 uses a bit-table [0xb78a80 + idx*4] and FF /2 [0x7e1318], while 0x7d96a8/0x7d9707 load [0xb78a80 + idx*4] then call FF /2 [0x7e11e8]/[0x7e11ec] with `+0xc` and `+0x8` field offsets. All calls register-indirect through IAT absolute dwords, not through a common [vt+idx] object vtable.
- Because the three positive-control byte strings supplied in the card do not match the file, the evidential verdict is H2 on the bytes actually present, with the control gate explicitly recorded as MISMATCH; no runtime claim is made.
- Exact-address symbol lookup found no fabricated symbol; exact hits (if any) are in result.json under exact_address_symbols.

Artifacts: `_r392/carda/result.json`, `_r392/carda/evidence.txt`, `_r392/carda/run.py` (reproducible script).
