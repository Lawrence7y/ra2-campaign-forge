# R295 round10 card A summary: vt slot table identity and slot-consumption profile

Role exec, family hy4, model work/cn:hy4flash-free. Static only; no gamemd.exe launch, no capstone detail=True, no invariant-file writes.

SLOT_TABLE_VERDICT=H2

## Inputs verified
- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (PASS)
- Corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (PASS)
- Corpus lines 1392706 (PASS)
- ImageBase 0x400000; .text 0x401000-0x7e038d; .rdata 0x7e1000-0x811074

## Discriminating evidence
Four real targets 0x7eeb54, 0x7eeb34, 0x7eeb14, 0x7eea54 each sit in .rdata and each has a distinct COL-style dword at vt-4:
- 0x7eeb50 -> 0x806a88, 0x7eeb30 -> 0x806b58, 0x7eeb10 -> 0x806af0, 0x7eea50 -> 0x806990
All four COL values lie in .rdata and their first dword is 0x00000000. Fake control 0x7eeb00 has vt-4 = 0x7eeafc holding 0x5d14a0 in .text with first dword 0x6c8b5553: it fails the structural check.

Eight-dword raw windows confirm seven .text function pointers per real table followed by one .rdata trailing dword. The 7-slot function values are:
- 0x7eeb54: 5d1710 5d07f0 5d09c0 5d05a0 5d0aa0 5d05d0 5d05f0
- 0x7eeb34: 5d17b0 5d0ae0 5d0c60 5d0610 5d0d10 5d0640 5d0660
- 0x7eeb14: 5d1850 5d0d40 5d0ec0 5d0670 5d0f70 5d06a0 5d06c0
- 0x7eea54: 5d1a30 5d1460 5d15e0 5d0790 5d1690 5d07c0 5d07e0

Direct-call profile from the corpus (exact E8 calls and exact E9 jumps): every one of the 28 real slot values has e8_count=0 and e9_count=0 with empty caller lists. slot0 union size is 4 of 4; all-28 union size is 28 of 28 with no duplicates; shared direct caller count is 0. Slot sets are entirely distinct, not overlapping.

## Controls
- Positive: 0x7ee350 slot0 raw bytes 90595c00 decode to 0x5c5990; corpus direct-caller map queried (e8=0, e9=0). PASS.
- Negative: fake vt 0x7eeb00 fails vt-4 COL structural check (COL in .text, nonzero first dword). PASS.
- Real vt-4 structural check: all four PASS. Corpus line-count scan check: PASS. No CONTROLS_FAILED emitted.

## Interpretation
H1 requires heavy slot-function overlap within one contiguous family; observed overlap is zero (28 distinct functions, no shared callers), so H1 is falsified by the discriminator. H2 is supported: four independent seven-slot groups, each fronted by a valid COL-style dword at vt-4, with mostly (here fully) distinct slot sets, and the fake control rejected by the same structural test. The 0x20-byte spacing between the first three targets is consistent with contiguous packing of 8-dword groups, but packing does not imply slot reuse.

Artifacts: _r295/round10/a/evidence_a.py (single-run script), _r295/round10/a/result_a.txt (full stdout, LF only, ends DONE then SLOT_TABLE_VERDICT=H2), this file.
