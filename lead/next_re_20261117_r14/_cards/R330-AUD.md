You are a static reverse-engineering auditor on t628. Requested budget: 80 turns. Deliver as soon as reproducible verification exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Use bounded TSV streaming and bounded PE reads only.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands, no header.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.

Question under audit: two executor cards claimed to establish field-0x50 provenance around 0x7d48a0, 0x7d4b26 and 0x7d596b. Card A outputs are in /home/t628/projects/ra2-campaign-forge/_r330/cardA/ and card B outputs in /home/t628/projects/ra2-campaign-forge/_r330/cardB/. Read their SUMMARY and result files if present, then independently re-derive every claim from the corpus and PE. Do not trust executor counts.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r330/audit/evidence.py that streams the entire TSV once and emits all output once to /home/t628/projects/ra2-campaign-forge/_r330/audit/result.txt. Verify and report each of these claims separately as AGREE, DISAGREE or UNSUPPORTED with the exact corpus row or PE bytes you used:
A1: strict owner of 0x7d4b26 is 0x7d4a10..0x7d4b8e and strict owner of 0x7d596b is 0x7d58f0..0x7d5a2a, using nearest preceding and following ret rows.
A2: esi is written at 0x7d4a73 from eax and at 0x7d4aa4 from [ebp+8] in the first owner; both writes occur before 0x7d4b26, so the single-provenance claim needs a dominance or reachability argument rather than a simple write count.
A3: esi is written only at 0x7d58fb from eax before 0x7d596b in the second owner.
A4: exact bytes at 0x7d4a73, 0x7d4aa4, 0x7d4b26, 0x7d58fb and 0x7d596b are 8bf0, 8b7508, 8b5650, 8bf0 and 8b7e50.
B1: strict owner of 0x7d48a0 and 0x7d48de is 0x7d482b..0x7d4974.
B2: exact bytes at 0x7d488d, 0x7d48a0, 0x7d48de and 0x7d48f0 are 397e50, 894650, 8b0da4cb8700 and 83f8??; report the exact bytes at 0x7d48f0 from the corpus instead of assuming.
B3: the only store to a register-based memory displacement 0x50 in the band 0x7d4800..0x7d5a70 is 0x7d48a0.
B4: no direct call or jmp in the corpus targets owner 0x7d482b..0x7d4974, or list all that do.
C1: physical row count is 1392706, parse failures are zero, TSV and PE hashes match the expected values, and every executor deliverable file exists, is LF only and has zero backticks.

Report a final tally of AGREE, DISAGREE and UNSUPPORTED. Any claim that cannot be decided from the corpus must be UNSUPPORTED, not AGREE. All files LF only, zero CR and zero backticks. Report requested turns 80 and actual harness turns if available.

Final files: _r330/audit/evidence.py, _r330/audit/result.txt, _r330/audit/AUDIT.md with the verdict table, exact counts, PE anchors, controls, hashes and turn counts.
