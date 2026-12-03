Work dir: /home/t628/projects/ra2-campaign-forge
PE: ra2bench/gamemd.exe, ImageBase 0x400000, sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
Corpus: _r281_lead/insn.tsv four columns VA TAB bytes TAB mnemonic TAB operands, sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 lines.
Hard limits: no backticks in card or output. No md.disasm detail=True over .text. Use corpus TSV for linear scan; pefile only for targeted byte windows. All background commands must use timeout. No gamemd.exe launch, no writes to invariant files. Request 80 turns. One script run outputs all evidence, statistics, self-tests and sha256. Finish with DONE.
# R295 fourth pass cross-family audit: recompute cards A and B from PE and corpus

You are a read-only cross-family auditor. Do NOT launch gamemd.exe, do NOT inject, do NOT write to invariant files, do NOT modify card deliverables. Request 50 turns. One script run only, no single-point probing.

Deliverables to audit: _r295/round4/a/cardA.py, cardA.txt, SUMMARY_A.md, _r295/round4/b/cardB.py, cardB.txt, SUMMARY_B.md.
Evidence output: _r295/round4/audit/audit.py, audit.txt, AUDIT_R295_ROUND4.md.
Recompute every claim from PE and corpus. For each claim print claim id, PASS or REFUTED, exact measured numbers, corpus line numbers or PE offsets. At least three positive and three negative self-tests. End with DONE.

Claim A1: PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, corpus 1392706 lines, all six deliverable files exist and are LF only.
Claim A2: corpus has exactly six direct E8 calls to 0x5d7590 at 0x5d7d5a, 0x5d7d86, 0x5d7db2, 0x5d7dde, 0x5d7e0a, 0x5d7e36; all lie in the window 0x5d7ce0..0x5d7e49.
Claim A3: six pushed literals are 0x830c00, 0x830bf4, 0x830bec, 0x830be4, 0x830bd8, 0x830bcc in triple order; the string at 0x830bf0 is the trailing character e of Siege at 0x830bec, while 0x830be4 is Unholy and 0x830bf4 is ManBattle.
Claim A4: six vtable immediates are 0x7eeebc, 0x7eeeb0, 0x7eeea4, 0x7eee98, 0x7eee8c, 0x7eee80 in triple order; each address holds three distinct dwords; slot0 values are 0x5d7ff0, 0x5d8010, 0x5d8030, 0x5d8050, 0x5d8070, 0x5d8090 and slot1 values are 0x5d8170, 0x5d81b0, 0x5d81f0, 0x5d8230, 0x5d8270, 0x5d82b0 in that order.
Claim B1: card B independently reports the same six literal and vtable sequences; both are strictly descending with deltas 12, 8, 8, 12, 12 for literals and 12 for vtables.
Claim B2: inside the window each of 0x7b4630, 0x5d7590 and 0x7b46f0 has exactly six E8 calls; the call VA triples per block match card A.
Claim B3: both card A and card B texts end with DONE and contain an explicit H1 or H2 or UNRESOLVED verdict; both SUMMARY files are nonempty and LF only.
Claim C1: fabricated inputs 0x12345670, 0x12345678 and 0x7eeec0 have zero corresponding corpus lines, PE labels or stores as applicable.
