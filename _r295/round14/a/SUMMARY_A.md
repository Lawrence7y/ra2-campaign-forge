# R295 round14 card A summary: in-place COL slot rewrite scan

Role exec, family hy4, model work/cn:hy4flash-free. Static only: raw PE bytes and the read-only corpus. No gamemd.exe launch, no whole-text detail disassembly, no invariant-file writes.

SLOT_REWRITE_VERDICT H2

## Definitions

A valid table passes the strict raw seven-slot predicate plus the RTTI TypeDescriptor name chain reused from round13: COL signature 0, cdoffset 0, TypeDescriptor in .rdata or .data with a .?AV or .?AU name ending in @@, CHD in .rdata with signature 0, and seven dwords in .text. A hit is a decoded corpus instruction that writes an immediate to an absolute memory destination equal to a valid table address plus a seven-slot offset, where the offsets are 0, 4, 8, 12, 16, 20 and 24. Raw byte substrings and register-indirect stores are excluded. H1 means at least one in-place slot rewrite exists, H2 means none exist, H3 means ambiguous or a control fails.

## Measured numbers

- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- Corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, lines 1392706
- Valid COL-prefixed seven-slot tables in 0x7ee800..0x7eec00: 23
- Slot target addresses tested, 23 tables times 7 offsets: 161
- Corpus rows: 1392706; ret boundaries: 31082
- Decoded absolute immediate-to-memory writes anywhere in the corpus: 889
- Decoded absolute memory operands of any form targeting the slot set: 0
- In-place slot rewrite hits: 0
- Tables with at least one in-place slot rewrite: 0
- Raw-byte substring rows, excluded from hits: 89
- Round13 stores of a table address as the immediate value: 89
- Of those, stores with an absolute memory destination: 0
- Positive control forced target: 0x87e848 in .data
- Positive control known source instructions: 2
- Positive control detected hits: 2
- Negative control pseudo-address: 0x7eeb00
- Negative control valid tables: 0; forced hits: 0
- Failed checks: 0

## Slot rewrite hits

None. The measured hit count is 0, so there are no rows of instruction address, bytes, mnemonic, operand, target table, slot offset, enclosing ret-bounded body or immediate text-address classification to report.

## Positive control

Because no strict table slot is written in the corpus, the detector was forced onto an absolute address that the corpus definitely writes: 0x87e848. The same detector recovers its source instruction(s).

Address | bytes | mnemonic | operand | immediate | immediate section | body
--- | --- | --- | --- | --- | --- | ---
0x409393 | c70548e88700c0934000 | mov | dword ptr [0x87e848], 0x4093c0 | 0x4093c0 | .text | 0x409360-0x4093a0
0x4093a1 | c70548e88700f0934000 | mov | dword ptr [0x87e848], 0x4093f0 | 0x4093f0 | .text | 0x4093a1-0x4093ae

Negative control 0x7eeb00 fails the strict RTTI predicate and yields zero hits across all seven slot offsets.

## Interpretation

All 23 strict tables have seven slot dwords, and the corpus contains 889 decoded absolute immediate-to-memory stores, but none has a target equal to a table address plus a seven-slot offset. The 89 round13 stores all carry a table address as the immediate value written into an object pointer field with a register-indirect destination, and none of them has an absolute destination. A raw-byte search would produce 89 rows, showing why the decoded operand test is the correct discriminator. The forced-target control recovers 2 source instruction(s), so the zero result is measured absence rather than a detector failure. The negative control produces zero hits. H1 and H3 are rejected.

## Reproduce

python3 _r295/round14/a/evidence_a.py

Body-boundary method: body start is the first non-nop opcode after the last ret before the site; body end is the first ret at or after the site. A site ending in jmp is flagged in result_a.txt and is an upper bound only.

