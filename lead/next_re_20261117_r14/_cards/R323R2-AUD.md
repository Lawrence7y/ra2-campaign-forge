# R323-R2 独立审计

You are a static reverse-engineering auditor on t628. Requested budget: 80 turns. Deliver as soon as reproducible verification exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Use bounded TSV streaming and bounded PE reads only.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.

Executor outputs: /home/t628/projects/ra2-campaign-forge/_r323/r2/cardA/ and /home/t628/projects/ra2-campaign-forge/_r323/r2/cardB/. Read their SUMMARY and result files, then independently re-derive every claim from the corpus and PE. Do not trust executor counts.

Write one Python script at /home/t628/projects/ra2-campaign-forge/_r323/r2/audit/evidence.py that streams the TSV once and emits all output once to /home/t628/projects/ra2-campaign-forge/_r323/r2/audit/result.txt. Verify and report each claim separately as AGREE, DISAGREE or UNSUPPORTED with exact corpus rows or PE bytes:
C0: hashes, physical row count 1392706, parse failures zero, executor deliverables LF only with zero CR and zero backticks.
A1: strict owner body of 0x7d13f8, exact three rows, and whether 0x7d13fc is an instruction inside that body with zero direct call sites.
A2: card A direct-call census for 0x7d13fc and 0x7d13f8, and the PE anchor at 0x7d144a call 0x7d13f8.
A3: card A chain heads 0x7d4881, 0x7d4a6e, 0x7d58f6 call 0x7d140b with the stated PE raw32 anchors, and the field-0x50 nodes are inside their own ret bodies.
A4: any runtime object-identity, constructor or same-family claim must be DISAGREE unless decoded rows prove it.
B1: strict bodies of 0x7c9442 and 0x7c946e, and the exact indirect call encoding at 0x7c94b3 to absolute slot 0x7e1278.
B2: card B direct calls at 0x7c944d and 0x7c9461 with exact targets and PE bytes.
B3: PE raw32 at 0x7e1278 and whether it equals 0x7d06e8; state UNSUPPORTED for any runtime slot-target claim.
B4: card B retry callback 0x7d06e8 body and the unresolved call eax at 0x7d06f5.
V1: overall verdicts A H2 and B H1 are supported or unsupported by the re-derived evidence.

Report a final tally of AGREE, DISAGREE and UNSUPPORTED. Any claim that cannot be decided from the corpus must be UNSUPPORTED, not AGREE. All files LF only, zero CR and zero backticks. Report requested turns 80 and actual harness turns if available. Any OVERTIME must be stated explicitly.

Final files: _r323/r2/audit/evidence.py, result.txt, AUDIT.md with verdict table, exact counts, PE anchors, controls, hashes and turn counts.
