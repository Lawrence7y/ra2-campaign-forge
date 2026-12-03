# R295 round11 evidence: shared slot bodies and sibling vt initialization families

## Questions and discriminating observations

Q-A: what base-class helper logic do the eight shared slot functions implement, and does slot position plus RTTI sibling pairing discriminate two semantic families? Discriminators: exact first-ret instruction counts, first-16-byte signatures, slot positions in the 23-table family, corpus E8/E9 direct caller counts, positive and negative control bodies.

Q-B: are the three cited VectorClass sibling vt tables initialized by the same constructor family as the four round10 DynamicVectorClass targets? Discriminators: COL/CHD/TypeDescriptor chain and nbase, byte-exact immediate write instructions with decoded instruction boundaries, canonical constructor window membership, fake-vt negative controls.

## Delivery summary

Free exec #1456 hy4flash-free, 31 turns, 183 seconds, no OVERTIME: _r295/round11/a/evidence_a.py, result_a.txt, SUMMARY_A.md, SLOT_BODY_VERDICT=H2.
Free exec #1457 hy4flash-free, 34 turns, 342 seconds, no OVERTIME: _r295/round11/b/evidence_b.py, result_b.txt, SUMMARY_B.md, SIBLING_VERDICT=H2.
DeepSeek audit #1458, 33 turns, 406 seconds, no OVERTIME: _r295/round11/audit/AUDIT.md, 199 lines, AUDIT_VERDICT=PASS, five claim verdicts PASS with three precision notes. Lead rule-D recompute _r295/round11/lead/lead_recompute.py 66 PASS 0 FAIL, output 76 lines.

Artifact sha256:
evidence_a.py ca311f664acf9b9721a4bdcde12c379bde45922f266e4a721f749bc3dbfc04ca
result_a.txt 1e9333e86726397b2221f1cfcde4cfc70dd6863ef2d1ea3cc4f707f423ca02ed
SUMMARY_A.md e0212ab4ad1ca981c3f830f994507b7841c7836c77c8bffb5a5814c5ccffe860
evidence_b.py 9610b159ca56e06579cd6d57f141ec27dd8c3d84e79968e635c533108cb1293c
result_b.txt 729bf4e1c2060f952673c1900457d02936cd7e5d21382260aac00c97fdc693bb
SUMMARY_B.md 3f4ebba5f4fb015438a6c6a61efb0419553593f18f763ee3730bbbcd160cd1ac
AUDIT.md fbedf927c56c05f0d6769114c98a8b1a5ba61691b89fb481345d1db5d03c58ac
lead_recompute.py 7fdd0fdf3bf28b9f93ac6492848131da86b99d73199bde93d16a24b4c98c3ac4
lead_recompute.txt e688869fe454e51897d193d5f69ffaad0719f5e4d02ac4af99a13ec0036a04a2

## Q-A result: SLOT_BODY_VERDICT=H2

First-ret instruction counts: 0x5d05f0 10, 0x5d0660 4, 0x5d06c0 4, 0x5d07e0 4, 0x5d07f0 35, 0x5d0ae0 26, 0x5d0d40 26, 0x5d1460 26. First-16-byte signatures were independently recomputed from raw PE windows and match the subagent report.

Four functions are FIELD_ACCESSOR at slot 6: 0x5d05f0, 0x5d0660, 0x5d06c0, 0x5d07e0. Four are COMPARISON_HELPER at slot 1: 0x5d07f0, 0x5d0ae0, 0x5d0d40, 0x5d1460. Each function appears in exactly two of the 23 COL-prefixed seven-slot tables in 0x7ee800..0x7eec00, one DynamicVectorClass and one VectorClass specialization of the same element type. Corpus E8 and E9 direct caller counts are zero for all eight; this is measured absence in the corpus and is not a claim about vtable-indirect runtime invocation. Positive control 0x401000 is 71 instructions to first ret, negative control 0x5d0611 is 18 instructions and is a CALL_HELPER body, so neither matches the target templates.

## Q-B result: SIBLING_VERDICT=H2

RTTI chains recomputed: 0x7eeb54/0x7eeb34/0x7eeb14/0x7eea54 are DynamicVectorClass with nbase 2; 0x7eeb74/0x7eeb94/0x7eebb4 are VectorClass with nbase 1. Fake controls 0x7eeb04 and 0x7eebc4 have vt-4 in .text and fail COL chain checks.

Decoded immediate-write sites: 0x7eeb74 has 9, 0x7eeb94 has 3, 0x7eebb4 has 3. Zero sibling writes fall in the canonical round10 constructor window 0x5cf8d7..0x5cf98e; that window contains the three known round10 writes 0x5cf94e, 0x5cf967, 0x5cf987. Secondary families exist at 0x5d006f, dedicated sibling constructors 0x5d16c0/0x5d1760/0x5d1800, and shared constructor 0x6ac8d0 that writes both 0x7eeb74 and 0x7eeb54. Conclusion: different write-origin family from the canonical round10 constructor, not absolute absence of any shared function.

## Audit precision notes, independently recomputed by lead

D1: result_b.txt lists 0x652c61 and 0x658801 as write instruction starts, but those addresses are immediate-field bytes. Raw bytes at 0x652c61 and 0x658801 are 74 eb 7e 00, while the actual C7 87 write instructions start at 0x652c5b and 0x6587fb with bytes c7 87 5c 12 00 00 74 eb 7e 00. Total write counts are unchanged.

D2: SUMMARY_B calls 0x5d0070 a destructor while result_b.txt marks the overlapping window 0x5cf7d2; the windows overlap. This does not affect vt attribution.

D3: the sibling set has a fourth member 0x7eeaf4, TypeDescriptor .?AV?$VectorClass@PAVMSSfxEntry@@@@, COL 0x806a20, nbase 1, slot1 0x5d1460 and slot6 0x5d07e0. It carries the MSSfxEntry pair that SUMMARY_B omitted.

C2 precision note: 23 is the count within 0x7ee800..0x7eec00; widening to 0x7ee400..0x7ef200 yields 44 tables. The family is not claimed closed.

## Verdict and boundaries

SLOT_BODY_VERDICT=H2 and SIBLING_VERDICT=H2, audit PASS, lead recompute 66/0. No runtime object identity is promoted. No FACT_INDEX or gate writes this round. No gamemd.exe launch, no whole-text detail disassembly, no invariant edits, no orphan process.
DONE
