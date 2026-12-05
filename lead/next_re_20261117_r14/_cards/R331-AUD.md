# R331-AUD 两人执行证据的独立审计

You are a static reverse-engineering auditor on t628. Requested budget: 80 turns. Deliver as soon as reproducible verification exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Use bounded TSV streaming and bounded PE reads only.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.

Executor outputs: /home/t628/projects/ra2-campaign-forge/_r331/cardA/ and /home/t628/projects/ra2-campaign-forge/_r331/cardB/. Read their SUMMARY and result files if present, then independently re-derive every claim from the corpus and PE. Do not trust executor counts.

Write one Python script at /home/t628/projects/ra2-campaign-forge/_r331/audit/evidence.py that streams the entire TSV once and emits all output once to /home/t628/projects/ra2-campaign-forge/_r331/audit/result.txt. Verify and report each claim separately as AGREE, DISAGREE or UNSUPPORTED with the exact corpus rows or PE bytes used:
C1: hashes match, physical row count is 1392706, parse failures are zero, and executor deliverables are LF only with zero backticks.
A1: ret bodies of 0x7c9430 and 0x7d140b have the body bounds and row counts stated by card A.
A2: card A full body dump exactly matches the corpus rows in each bounded body.
A3: card A vptr-like immediate write count and write list match the corpus.
A4: card A call inventory and direct call-site list for each callee match the corpus.
A5: card A final return sequences and eax producers match the corpus.
A6: card A PE anchors match raw32 bytes and computed file offsets.
B1: ret bodies of 0x7dc703 and 0x7cd904 have the body bounds and row counts stated by card B.
B2: card B post-call rows and eax uses match the corpus.
B3: card B field-0x50 access list matches the corpus.
B4: card B caller-body memory-write and after-call inventory matches the corpus.
B5: card B PE anchors match raw32 bytes and computed file offsets.
V1: card A verdicts and card B verdicts are supported or unsupported by the re-derived rows; any runtime or constructor overreach must be DISAGREE.

Report a final tally of AGREE, DISAGREE and UNSUPPORTED. Any claim that cannot be decided from the corpus must be UNSUPPORTED, not AGREE. All files LF only, zero CR and zero backticks. Report requested turns 80 and actual harness turns if available. Any OVERTIME must be stated explicitly.

Final files: _r331/audit/evidence.py, _r331/audit/result.txt, _r331/audit/AUDIT.md with verdict table, exact counts, PE anchors, controls, hashes and turn counts.
