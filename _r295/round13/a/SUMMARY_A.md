# R295 round13 card A summary: COL-table immediate write sites

Role exec, family hy4, model work/cn:hy4flash-free. Static only: raw PE bytes and the read-only corpus. No gamemd.exe launch, no capstone, no invariant-file writes.

CONSTRUCTOR_VERDICT H2

## Definitions

A valid table passes both the raw seven-slot check (seven consecutive dwords in .text) and the RTTI check (COL signature 0, cdoffset 0, TypeDescriptor .?AV/.?AU name ending @@, CHD in .rdata with signature 0). A write is a decoded corpus instruction with an immediate equal to the table address and a memory destination. A constructor-like body is a complete ret-bounded body containing three or more distinct table-address writes. H1 means all 23 tables are constructor-like; H2 means only a strict subset is; H3 means the discriminator is ambiguous or a control fails.

## Measured numbers

- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- Corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, lines 1392706
- Valid COL-prefixed seven-slot tables in 0x7ee800..0x7eec00: 23
- Decoded immediate-to-memory writes: 89, all mnemonic mov dword ptr
- Tables with zero decoded immediate writes: 0
- Complete ret-bounded bodies containing writes: 55
- Constructor-like bodies (>=3 distinct tables): 4
- Tables covered by constructor-like bodies: 12 of 23
- Tables with only non-constructor-like writes: 11
- Writes inside canonical window 0x5cf8d7..0x5cf98e: 3
- Canonical body: 0x5cf8d5-0x5d006c
- Constructor-like writes: 12; non-constructor writes: 77
- Failed checks: 0

## Compact write-site table

Table | TypeDescriptor | writes | sites | constructor-like bodies
--- | --- | --- | --- | ---
0x7ee814 | .?AVUnholyAlliance@@ | 3 | 0x5cb3c8,0x5cb3e0,0x5cb543 | NONE
0x7ee8e8 | .?AVMSAnim@@ | 21 | 0x5cb6c0,0x5cb77b,0x5cc31b,0x5cc795,0x5cc841,0x5cce7a,0x5cd361,0x5cd3b1,0x5cd5a5,0x5ce4da,0x5ce67a,0x5ce7c6,0x5ceb69,0x5cebaf,0x5cebff,0x5cec4f,0x5cec95,0x5cecee,0x5ced25,0x5ced55,0x5ced8a | NONE
0x7ee910 | .?AVMSShapeAnim@@ | 8 | 0x5cb721,0x5cb756,0x5cbd6a,0x5cc296,0x5cc2f6,0x5ceb86,0x5cebd6,0x5cec26 | NONE
0x7ee938 | .?AVMSFadeAnim@@ | 1 | 0x5cbd8d | NONE
0x7ee960 | .?AVMSOverlayAnim@@ | 1 | 0x5cc2ca | NONE
0x7ee988 | .?AVMSBinkAnim@@ | 3 | 0x5cc7c8,0x5cc827,0x5cec77 | NONE
0x7ee9b0 | .?AVMSVQAnim@@ | 4 | 0x5cca71,0x5ccc81,0x5cce47,0x5cecb6 | NONE
0x7ee9d8 | .?AVMSBitPrintAnim@@ | 3 | 0x5cd387,0x5cd3a6,0x5ced16 | NONE
0x7eea00 | .?AVMSPrintAnim@@ | 2 | 0x5cd5e3,0x5ced46 | NONE
0x7eea2c | .?AVMSPCXAnim@@ | 4 | 0x5ce505,0x5ce6a5,0x5ce7b6,0x5ced76 | NONE
0x7eea54 | .?AV?$DynamicVectorClass@PAVMSSfxEntry@@@@ | 2 | 0x5cee2f,0x76c3c1 | 0x5cedd0-0x5cee55
0x7eea74 | .?AV?$DynamicVectorClass@PAVMSAnimEntry@@@@ | 1 | 0x5cee16 | 0x5cedd0-0x5cee55
0x7eea94 | .?AV?$DynamicVectorClass@PAVMapStage@@@@ | 1 | 0x5cedea | 0x5cedd0-0x5cee55
0x7eeab4 | .?AV?$VectorClass@PAVMapStage@@@@ | 3 | 0x5ceec0,0x5d18a6,0x5d18f6 | 0x5cee60-0x5ceee3
0x7eead4 | .?AV?$VectorClass@PAVMSAnimEntry@@@@ | 3 | 0x5cee93,0x5d1946,0x5d1996 | 0x5cee60-0x5ceee3
0x7eeaf4 | .?AV?$VectorClass@PAVMSSfxEntry@@@@ | 5 | 0x5cee70,0x5d19e6,0x5d1a36,0x76c8ed,0x76f228 | 0x5cee60-0x5ceee3
0x7eeb14 | .?AV?$DynamicVectorClass@PAVMapSelection@@@@ | 1 | 0x5cf987 | 0x5cf8d5-0x5d006c
0x7eeb34 | .?AV?$DynamicVectorClass@PAVMSTextEntry@@@@ | 1 | 0x5cf967 | 0x5cf8d5-0x5d006c
0x7eeb54 | .?AV?$DynamicVectorClass@VPoint2D@@@@ | 6 | 0x5cf94e,0x652a34,0x652a5a,0x6568f9,0x656a41,0x6ac92a | 0x5cf8d5-0x5d006c
0x7eeb74 | .?AV?$VectorClass@VPoint2D@@@@ | 9 | 0x5d011c,0x5d16c6,0x5d1716,0x652c33,0x652c5b,0x6587d3,0x6587fb,0x658d7c,0x6ac8ec | 0x5d006d-0x5d0188
0x7eeb94 | .?AV?$VectorClass@PAVMSTextEntry@@@@ | 3 | 0x5d00f7,0x5d1766,0x5d17b6 | 0x5d006d-0x5d0188
0x7eebb4 | .?AV?$VectorClass@PAVMapSelection@@@@ | 3 | 0x5d00d2,0x5d1806,0x5d1856 | 0x5d006d-0x5d0188
0x7eebe4 | .?AV?$DynamicVectorClass@PAVMSSfx@@@@ | 1 | 0x5d1aec | NONE

## Constructor-like bodies in full

Body | distinct tables | sites in canonical window
--- | --- | ---
0x5cedd0-0x5cee55 | 0x7eea54,0x7eea74,0x7eea94 | 0
0x5cee60-0x5ceee3 | 0x7eeab4,0x7eead4,0x7eeaf4 | 0
0x5cf8d5-0x5d006c | 0x7eeb14,0x7eeb34,0x7eeb54 | 3
0x5d006d-0x5d0188 | 0x7eeb74,0x7eeb94,0x7eebb4 | 0

## Negative controls

- Pseudo-address 0x7eeb00: vt-4=0x5d14a0 in .text, sig=0x6c8b5553, pTD=0x8c840f, TD name='', CHD=0x5c8b0000 sig=NONE, structural=FAIL, decoded memory writes=0
- Pseudo-address 0x7eebc4: vt-4=0x5d0e30 in .text, sig=0xf18b5653, pTD=0xd5e3811, TD name='', CHD=0xe8500c74 sig=NONE, structural=FAIL, decoded memory writes=0

## Interpretation

The canonical round10 window is a three-table constructor-like body, but it is one of 4 such bodies, not a universal initializer for the family. The remaining 11 tables have decoded stores only in bodies with fewer than three distinct table writes; that is measured absence of the constructor-like discriminator, not absence of stores. All 23 tables have at least one store and the two pseudo-addresses fail RTTI with zero decoded stores, so H1 and H3 are rejected.

## Reproduce

python3 _r295/round13/a/evidence_a.py

Body-boundary method: body start is the first non-nop opcode after the last ret before the site; body end is the first ret at or after the site. A site ending in jmp is flagged in result_a.txt and is an upper bound only.

