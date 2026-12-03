# R295 round4 evidence: six dispatcher triples label and vtable classification

## Setup and integrity
- Work dir: /home/t628/projects/ra2-campaign-forge
- PE: ra2bench/gamemd.exe, ImageBase 0x400000, sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- Corpus: _r281_lead/insn.tsv, sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 lines
- No md.disasm detail=True over .text. Corpus TSV linear scan only; pefile used for targeted byte windows. No gamemd.exe launch. All background commands used timeout; no orphan processes.

## Question and discriminating observation
Question: inside the unrolled body at 0x5d7ce0..0x5d7e49, do the six 0x7b4630 / 0x5d7590 / 0x7b46f0 triples cleanly represent six distinct registrations with matching lexicographic pointer offsets, or does at least one triple break the template?
- Card A H1: six clean, structurally identical registrations; H2: at least one triple deviates structurally.
- Card B H1: six push literals strictly descending and six vtables strictly descending one-to-one; H2: either sequence not strictly descending or not one-to-one.
- Discriminating observations: exact pushed literals and containing strings, exact vtable store offsets and immediates, exact lea edx source offsets at each 0x5d7590, and PE dwords at each vtable.

## Byte facts (lead recalc, 27/27 PASS)
- Six E8 to 0x5d7590: callers 0x5d7d5a, 0x5d7d86, 0x5d7db2, 0x5d7dde, 0x5d7e0a, 0x5d7e36 (corpus lines 666034/43/52/61/70/79), stride 0x2c. Each block has 0x7b4630 at caller-0x0d and 0x7b46f0 at caller+0x09; 13-line stride from construct call to dispatch call.
- Push literals in call order: 0x830c00 Battle, 0x830bf4 ManBattle, 0x830bec Siege, 0x830be4 Unholy, 0x830bd8 FreeForAll, 0x830bcc Cooperative. All six are first bytes of NUL-terminated strings. Deltas: 0xc, 0x8, 0x8, 0xc, 0xc.
- 0x830bf0 is the trailing e of the Siege string at 0x830bec. It is not one of the six pushed literals; the audit card was corrected before dispatch after the main session caught an initial mislabel of it as interior to Unholy.
- Vtable immediates: 0x7eeebc, 0x7eeeb0, 0x7eeea4, 0x7eee98, 0x7eee8c, 0x7eee80, deltas all 0xc. Their store offsets: 0x10, 0x10, 0x14, 0x18, 0x1c, 0x20.
- PE slot0 dwords at those vtables: 0x5d7ff0, 0x5d8010, 0x5d8030, 0x5d8050, 0x5d8070, 0x5d8090. Slot1 dwords: 0x5d8170, 0x5d81b0, 0x5d81f0, 0x5d8230, 0x5d8270, 0x5d82b0. Both sets six-distinct.
- Structural nuance T1: the first triple stores its vtable at [esp+0x10] but loads edx from [esp+0xc] before 0x5d7590; triples T2..T6 load edx at the same offset as the vtable store (0x10/0x14/0x18/0x1c/0x20). T1 also has lea ecx,[esp+0xc] before 0x7b4630 while T2..T6 use [esp+8]. Therefore the six triples are distinct and ordered but not byte-identical templates. This is the basis for card A H2; card B H1 holds at the level of sequence ordering and one-to-one correspondence. The two verdicts answer different hypotheses and do not contradict on any measured number.
- Negative controls: fabricated caller 0x12345670 zero corpus lines; fabricated label 0x12345678 zero PE mapping; fabricated vtable 0x7eeec0 zero stores; fabricated target 0x5d7591 zero E8 edges. All PASS.

## Subagents and cross-family audit
- Free exec card A task 1428: 35 turns, 308 s, hy4flash-free, no OVERTIME, DONE-A H2. Deliverables _r295/round4/a/cardA.py|cardA.txt|SUMMARY_A.md.
- Free exec card B task 1429: 21 turns, 142 s, hy4flash-free, no OVERTIME, DONE-B H1. Deliverables _r295/round4/b/cardB.py|cardB.txt|SUMMARY_B.md.
- Deepseek audit task 1430: 28 turns, 324 s, no OVERTIME. A1/A2/A3/A4/B1/B2/C1 PASS, B3 REFUTED.
- Rule D main-session recompute: _r295/round4/lead/lead_recalc.py, one run, 27/27 PASS, output lead_recalc.txt. Independently confirmed all numeric claims and the T1 offset nuance from PE+corpus. Additionally confirmed B3 by direct grep: cardA.txt DONE=0, SUMMARY_A.md DONE=0, cardB.txt DONE=1, SUMMARY_B.md DONE=1, all CR=0. B3 is a delivery-format defect only; it does not affect the H2 data verdict.
- Auditor side note recomputed: the window has seven push instructions; the extra one is push 0x5d5b20 at 0x5d7d0d, outside the six label pushes. Both cards counted only push literals in 0x830b00..0x830cff, so their six is correct under that scope.

## Gate and ledger discipline
- check_disc.py exit 1 with 2 FAIL (C16 348/350, C16b 34 unpinned). Current state not backfilled. No FACT_INDEX promotion: these are context/static classification findings, not new pinned fact rows. Runtime object identity, container values and dynamic landing points remain win-main tasks. No meta-audit topics touched; dead lines not revisited.
