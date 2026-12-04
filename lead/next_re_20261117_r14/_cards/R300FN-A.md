# R300FN Card A - exact operand references to the array bound globals

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as a reproducible result exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Use bounded PE byte seeks and the decoded TSV only. All output files must be LF only, zero CR and zero backticks.

Question: beyond the already classified 0x7c970c and 0x7cbe1c helper bodies, are there any other strict function bodies that read or write 0xb78bc0 or 0xb78bbc, and do any of those references constitute a writer or a function pointer registration? Distinguishing observation: a complete exact operand-token census of both global addresses across the decoded corpus, grouped into containing ret-bounded bodies, with per-site read/write classification and raw byte checks at each site.

Hypotheses:
H1: both globals are referenced only inside the known 0x7c970c and 0x7cbe1c helper family, with no outside writer and no absolute-address function pointer registration.
H2: at least one exact operand reference lies outside those bodies, or one site writes a value other than the known start/end scratch updates, or a site stores an immediate that could be interpreted as a code address.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.
Prior evidence is a clue only, not authority:
/home/t628/projects/ra2-campaign-forge/_r300_r3/EVIDENCE_R300_R3.md

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r300fn/cardA/evidence.py that performs one streaming TSV pass plus bounded PE reads, emitting all evidence in one file _r300fn/cardA/result.txt. In that one run collect:
1. every TSV row whose operands contain exact token 0xb78bc0 or exact token 0xb78bbc, with line number, address, bytes, mnemonic, operands and a classified operation; exact token means the hex address appears as a standalone operand token, not as a substring of a longer number.
2. group all hits by plausible containing ret-bounded body: for each hit, scan backward and forward in the streamed row list to the nearest ret instruction that bounds the body, print body start, body end, row count and the hit addresses inside it.
3. for each hit address, read 16 raw bytes from the PE using VA minus 0x400000 after confirming the VA maps inside a PE section, and print hex; assert the raw bytes contain the little-endian dword of the global when the operand is an absolute memory reference.
4. corpus-wide counts for each global, plus zero-hit negative controls at fake addresses 0xb78bc1 and 0xb78bbd, plus a positive control that the known writes at 0x7c9761, 0x7c976c and 0x7c9778 are present with their exact bytes.
5. for any outside-body hit, check whether the containing body has a direct E8 or E9 edge into a known function pointer table by scanning exact decoded target operands in the streaming pass; report zero or the exact list.
6. print PE hash, TSV hash, corpus row count, result CR count and result backtick count; assert CR and backtick counts are zero.

Output _r300fn/cardA/result.txt and _r300fn/cardA/SUMMARY_A.md with verdict H1 or H2, exact addresses, raw bytes, counts, hashes, controls, and requested versus actual turn count if available. Do not start gamemd, do not do whole-text detail disassembly, do not claim runtime behavior, and do not edit gate or FACT_INDEX files.
