# SUMMARY B - R312 lifecycle write at 0x7d482c

VERDICT: H1 (copy-on-write install of the 0x87cb20 table).

## Key numbers
- VERDICT: H1
- TSV rows: 1392706
- insn.tsv sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (PASS)
- gamemd.exe sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (PASS)
- symbols.json sha256: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 (PASS)
- 0x87cb20 exact operand-token hits: 3
- +0x50 memory-write rows with imm/reg source: 901
- fake 0x87cb21 token hits: 0
- controls: PC1=PASS PC2=PASS PC3=PASS NC=PASS

## Findings
- 0x7d140b allocates or finds an object whose field +0x50 is set to 0x87cb20 by
  helper 0x7d13fc (mov dword ptr [eax + 0x50], 0x87cb20).
- Lifecycle caller 0x7d482c calls 0x7d140b at 0x7d4881, keeps the result in ESI.
- 0x7d4888 loads 0x87cb20 into EDI; 0x7d488d compares [esi + 0x50] with EDI and
  branches to 0x7d48b9 when they differ (table already private).
- On the equal path, 0x7c9430 allocates a replacement stored into [esi + 0x50] at
  0x7d48a0, and 0x7d0a20 is called with EDI (old value 0x87cb20) as copy source.
- Destructor-style body 0x7d1472 loads +0x50 into EAX at 0x7d14ea, compares to
  0x87cb20 at 0x7d14ed, and je 0x7d14f2 skips the free at 0x7d14f4-0x7d14f5 for the
  shared table. Private copies are freed; the shared table is not.
- These facts together establish copy-on-write installation, hence H1.

## Deliverables
- _r312/cardB/evidence.py
- _r312/cardB/result.txt
- _r312/cardB/SUMMARY_B.md
