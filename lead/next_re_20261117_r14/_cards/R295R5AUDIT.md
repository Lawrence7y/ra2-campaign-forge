Work dir: /home/t628/projects/ra2-campaign-forge
PE: ra2bench/gamemd.exe, ImageBase 0x400000, sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
Corpus: _r281_lead/insn.tsv four columns VA TAB bytes TAB mnemonic TAB operands, sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 lines.
Hard limits: no backticks in card or output. No md.disasm detail=True over .text. Use corpus TSV for linear scan; pefile only for targeted byte windows. All background commands must use timeout. No gamemd.exe launch, no writes to invariant files or deliverables. Request 50 turns. One script run outputs all evidence, statistics, self-tests and sha256. Finish with DONE.
# R295 round5 cross-family audit: recompute cards A and B from PE and corpus

You are a read-only cross-family auditor. Do NOT launch gamemd.exe, do NOT inject, do NOT modify card deliverables or invariant files. One script run only, no single-point probing.

Deliverables to audit: _r295/round5/a/cardA.py, cardA.txt, SUMMARY_A.md, _r295/round5/b/cardB.py, cardB.txt, SUMMARY_B.md.
Evidence output: _r295/round5/audit/audit.py, audit.txt, AUDIT_R295_ROUND5.md.
Recompute every claim from PE and corpus independently. For each claim print claim id, PASS or REFUTED, exact measured numbers, corpus line numbers or PE offsets. At least three positive and three negative self-tests. End with DONE.

Claim A1: PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, corpus 1392706 lines, and all six deliverable files exist and are LF only.
Claim A2: 0x7b4630 window is 0x7b4630..0x7b468b inclusive, 41 instructions, ends c20400 ret 4; its only memory writes are mov [ebx],0 at 0x7b463b, mov [ebx],eax at 0x7b465e, mov byte [eax],0 at 0x7b4662, rep movsd at 0x7b467d and rep movsb at 0x7b4684; the arg comes from [esp+0xc] at 0x7b4632 after three pushes.
Claim A3: six E8 calls to 0x5d7590 occur at exactly 0x5d7d5a, 0x5d7d86, 0x5d7db2, 0x5d7dde, 0x5d7e0a, 0x5d7e36 with stride 0x2c; the 0x7b4630 call VA in each block is caller minus 0x0d.
Claim A4: for each triple, the vtable store slot and the edx-source slot before 0x5d7590 align for T2..T6 (0x10/0x14/0x18/0x1c/0x20) but T1 stores its vtable at 0x10 and loads edx from 0xc. The ecx-slot before 0x7b4630 is 0xc for T1 and 0x8 for T2..T6 (inherited from preceding 0x7b46f0 cleanup). The six vtables are 0x7eeebc, 0x7eeeb0, 0x7eeea4, 0x7eee98, 0x7eee8c, 0x7eee80. Check which of these numbers card A reports and FLAG any mismatch from corpus ground truth.
Claim B1: 0x5d7590 entry bytes are 81ec14010000 sub esp,0x114; edx is saved by mov [esp+0x6c],edx at 0x5d759a; esi receives ecx at 0x5d7598; ecx is saved by mov [esp+0x68],ecx at 0x5d75aa.
Claim B2: card B text and card A text each end with DONE and contain an explicit H1 or H2 or UNRESOLVED verdict; both SUMMARY files are nonempty and LF only.
Claim B3: every indirect call (ff1x) within the first 0x120 bytes of 0x5d7590 has operands that do not reference a value loaded from [esp+0x6c]; report each VA and operand, or report zero if none.
Claim C1: fabricated inputs 0x12345670, 0x12345678 and 0x7eeec0 have zero corresponding corpus lines, PE labels or stores as applicable; a fabricated stack slot [esp+0x200] has zero vtable stores in the six-body window.
