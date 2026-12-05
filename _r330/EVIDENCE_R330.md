# R330 Static Main Attack Evidence

Round R330, date 2026-12-05. Static only. No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference, no gate or FACT_INDEX edit. Corpus TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706; PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.

## Questions and verdicts

Q1: which concrete rows establish the esi object base that feeds the two field-0x50 loads at 0x7d4b26 and 0x7d596b, and can esi be traced to a constructor or caller? Verdict H2. Family 1 has two esi definitions before 0x7d4b26: 0x7d4a73 mov esi,eax and 0x7d4aa4 mov esi,[ebp+8]; the later stack-argument definition is last before the load, with a decoded CFG path that bypasses 0x7d4aa4, so the single-provenance claim fails. Family 2 has exactly one esi definition before 0x7d596b, 0x7d58fb mov esi,eax, where eax is the return of call 0x7d140b. Constructor attribution is not claimed.

Q2: do the store at 0x7d48a0, the sentinel compare at 0x7d488d and the count reader at 0x7d48de belong to one object lifetime on the same esi base? Verdict H1. All lie in owner 0x7d482b..0x7d4974; esi is established at 0x7d4886 mov esi,eax and not redefined before the count-reader window; eax at 0x7d48a0 is the return of call 0x7c9430 at 0x7d4898 with no intervening eax write, and 0x7d48a0 is the only register-based [reg+0x50] store in 0x7d4800..0x7d5a70.

## Auditor cross-check and lead recomputation

Three free HY4 cards: task 2064 executor A 11 harness turns 1.92 min Q1 H2; task 2065 executor B 10 harness turns 3.65 min Q2 H1; task 2067 auditor 17 harness turns 5.82 min AGREE 6 DISAGREE 3 UNSUPPORTED 0. No OVERTIME. Auditor A1/DISAGREE flags the executor body endpoint labels 0x7d4b8e and 0x7d5a2a versus first-instruction bodies 0x7d4b90 and 0x7d5a2c. Auditor B2/DISAGREE flags the card placeholder 83f8?? at 0x7d48f0; actual bytes are 3bc1. Auditor B4/DISAGREE lists two internal jmps 0x7d48f8 to 0x7d48cf and 0x7d49ac to 0x7d4970, already in executor B result. Lead rule-D script _r330/lead/ruleD_recompute_r330.py independently verified exact rows, PE prefixes, ret bounds, esi defs, field-0x50 store census, jump flows, hygiene and audit tally: 62/62 PASS positive, 61/62 with exactly the intended corpus-hash flip under R330_NEG=1.

## Artifacts

_r330/cardA/evidence.py, result.txt, SUMMARY_A.md; _r330/cardB/evidence.py, result.txt, SUMMARY_B.md; _r330/audit/evidence.py, result.txt, AUDIT.md; _r330/lead/ruleD_recompute_r330.py, ruleD_positive.out, ruleD_negative.out; EVIDENCE_R330.md. All evidence files LF only zero CR zero backticks. No orphan process at closeout.
