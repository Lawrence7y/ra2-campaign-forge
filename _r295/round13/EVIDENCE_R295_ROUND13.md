# R295 round13 evidence: COL table constructor write sites and caller graph

## Questions and discriminating observations

Q-A: do the COL-prefixed seven-slot tables have a single canonical constructor, or several constructor-like bodies, and how are the 23 table addresses written in decoded immediate-to-memory instructions? Discriminators: raw seven-slot predicate plus valid RTTI chain, decoded operand of immediate writes, and three-or-more-distinct-table body threshold.

Q-B: are those constructor-like bodies connected through shared helper functions or direct calls to the round11 eight shared slot functions? Discriminators: instruction-boundary E8/E9 calls, cross-body callee reuse, and direct callers of the four candidate bodies.

## Delivery summary

Free exec #1464 hy4flash-free, 30 turns, 269 seconds, no OVERTIME: _r295/round13/a/evidence_a.py, result_a.txt, SUMMARY_A.md, CONSTRUCTOR_VERDICT=H2.
Free exec #1465 hy4flash-free, 33 turns, 560 seconds, OVERTIME note 9.33 min versus 8 min: _r295/round13/b/evidence_b.py, result_b.txt, SUMMARY_B.md, CALLGRAPH_VERDICT=H2.
DeepSeek audit #1466, 27 turns, 310 seconds, no OVERTIME: _r295/round13/audit/AUDIT.md, AUDIT_VERDICT=PASS, five claims PASS. Lead rule-D recompute _r295/round13/lead/lead_recompute.py 22 PASS 0 FAIL.

Artifact sha256:
evidence_a.py 034732c3259310b6938ea4aa10f59c4f55390e0cd3478cf1ea909ac05e524c97
result_a.txt 3dacfc352b8a516a88e3ad59a086e91721ef884035a24cdc66a4d6801a2b71cb
SUMMARY_A.md 0a6b3ec1d3a989f9f8fa0c9bb0c3551bd36182cc6c0bc149e85fa7b6c68829e1
evidence_b.py 1a62395aec6662f5662d6184a442545547841e4aa070547d41e6629abe8309cd
result_b.txt 03e1fb96628b5e0de343dca3ef80967d30465c9fac0eb3f9f4ac16d49eb81e5f
SUMMARY_B.md ca0f47291bb5e725128772d9bc3ae9d0f6bfd237ac90af2f01dd4c66df097749
AUDIT.md 8c180d051dd9dfb0da94e33026071015d466539ea50769956545c182c5906c1e
lead_recompute.py 77c02c970e57a1be54f14f6e71dbb458852d34588e9527ece8d50d05edad6933
lead_recompute.txt 2e78e57f3956b58da5faf990ae8efff6c797ad844145eba2d9fd67cc7bc3835d

## Result

Strict raw+RTTI predicate returns 23 valid COL-prefixed seven-slot tables in 0x7ee800..0x7eec00. There are 89 decoded immediate-to-memory writes covering all 23 tables, distributed across 55 ret-bounded write bodies. Four bodies contain three or more distinct table writes and cover 12 of 23 tables:
0x5cedd0 to 0x5cee55 writes 0x7eea94, 0x7eea74, 0x7eea54;
0x5cee60 to 0x5ceee3 writes 0x7eeaf4, 0x7eead4, 0x7eeab4;
0x5cf8d5 to 0x5d006c writes 0x7eeb54, 0x7eeb34, 0x7eeb14;
0x5d006d to 0x5d0188 writes 0x7eebb4, 0x7eeb94, 0x7eeb74.
The canonical window 0x5cf8d7..0x5cf98e contains exactly three writes: 0x5cf94e, 0x5cf967, 0x5cf987. CONSTRUCTOR_VERDICT=H2: the canonical body is one of four constructor-like bodies and covers only half the family, so a single-canonical-constructor model is refuted.

CALLGRAPH_VERDICT=H2: the four constructor-like bodies have real E8 callers; cross-body shared callees are 0x7b4620, 0x7b46f0, 0x7b6760 and 0x7c8b3d, none of which itself writes three or more table addresses. No direct call from those bodies reaches the eight round11 shared slot functions. Positive control 0x5d0626 uses bytes e8 12 85 1f 00 and targets 0x7c8b3d. Negative control 0x7eeb00 has vt-4 0x5d14a0 in .text, invalid RTTI signature and zero decoded writes.

## Audit precision notes, independently recomputed by lead

C1 is a true count-neutral precision defect. Card A body start is previous ret byte plus one, so 0x5cf8d5 and 0x5d006d are not instruction boundaries: bytes before them contain c2 04 00 and c2 08 00. The semantic entries are 0x5cf8e0 with bytes 83ec2c5355568be9 and 0x5d0070 with bytes 5355568bf133db. Card A start column must not be cited as a function entry. The end 0x5d006c is reliable and the four-body counts are unchanged.
C2: card B CTRL_BOUNDARY_CALLS missing set is computed from the corpus call rows themselves, so it cannot fail; the informative value is nonboundary_hits, which is 0 for 0x5cedd0 and 0x5cee60 but 2 for 0x5cf8e0 and 2 for 0x5d0070. This does not change the direct-call claims.
C3: cross-body shared callee evidence rests on CALLEES_THAT_THEMSELVES_WRITE_3PLUS_TABLES=0, which lead independently confirms.
C4: all_imm is a dead expression and enclosing tail reads module-level a; neither changes the 89-write result.
C5: both evidence scripts correctly use rstrip newline only; a bare rstrip would drop rows with empty operands and produce wrong body counts.

## Boundaries

No FACT_INDEX or gate changes. No gamemd.exe launch, no whole-text detail disassembly, no invariant edits, no meta-audit topics, no dynamic or runtime identity claims. All verdicts are static PE and corpus evidence only.
