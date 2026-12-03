# R295 round14 card B summary: independent slot-target cross-check and body context

SLOT_CONTEXT_VERDICT=H2

All numbers below were measured in one run from raw PE bytes and the read-only corpus.
No gamemd.exe launch, no whole-text detail disassembly, no invariant-file writes, no backticks.

## Inputs and controls

- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- Corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- Corpus lines 1392706
- Strict COL-prefixed seven-slot tables in 0x7ee800..0x7eec00: 23
- Slot target addresses table+0 through table+24: 161
- Corpus rows whose decoded bracketed destination is one of those targets: 0
- Accepted decoded memory-write slot hits: 0
- Rejected candidates: 0
- Slot hits whose written immediate is a .text address: 0
- Distinct body groups among hits: 0
- Failed checks: 0
- Positive call control 0x5d0626 to 0x7c8b3d: PASS
- Positive write control 0x5cbd8d: PASS
- Negative pseudo-address 0x7eeb00: structural=FAIL, valid_tables=0, hits=0

## Method

A table is accepted only when its seven slot dwords are .text addresses and vt-4 is a COL pointer with signature 0, cdoffset 0, a TypeDescriptor name beginning .?AV or .?AU and ending @@, and a .rdata CHD with signature 0. A candidate is accepted only when the corpus row has a bracketed absolute destination equal to table+N and a bounded detail disassembly at that exact address reports an absolute memory destination with zero base and zero index. Raw little-endian dword occurrences are printed only as context and are never accepted as hits. Body start uses the round13 corrected semantic entry rule: the next decoded instruction after a ret is not automatically an entry; a start is accepted only when it is a corpus call target, and a body ends at ret, int3, or the next semantic start within 8192 bytes.

## Hit context

No decoded memory-write instruction in the corpus has an absolute bracketed destination equal to table+N for any accepted table and any N in 0,4,8,12,16,20,24.

## Interpretation

H2 is supported: the decoded relation to these 23 tables is an out-of-line store of the table address into an object field, not a decoded immediate store into a table slot. There is therefore no constructor-like, destructor-like, or late vt-swap body pattern to classify for in-place slot writes, and no decoded text-address slot write indicating a vtable copy or patch path.

## Reproduce

python3 _r295/round14/b/evidence_b.py
