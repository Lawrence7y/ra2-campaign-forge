# R297AM Card A - global read bodies and dispatch path

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as a reproducible result exists. Do not launch gamemd.exe. Do not use whole-.text detail disassembly. Do not edit gate files, FACT_INDEX, CR invariants or the four pieces.

Question: do all five read sites of global 0xb0cc1c feed the 0x6d1770 and 0x6d17b1 dispatch pair through the 0xb0cb78 index table and the 0xb0c1c0 plus index times 0x60 structure table. H1: every read-site containing body references both 0xb0cb78 and 0xb0c1c0, each has an exact decoded E8 or E9 in-edge path terminating at one of the two dispatch bodies, and the only decoded in-edges into those dispatch bodies come from their own paired bodies. H2: any read body lacks one of those table references, has no such decoded path, or the dispatch bodies have direct decoded in-edges from elsewhere. The distinguishing observation is a one-pass corpus census that emits every read-site row, its ret-bounded body, exact decoded E8 and E9 edges between those bodies and the dispatch starts, PE byte anchors, plus fake-target and hash controls.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000, .text VA 0x401000 raw offset 0x1000, .data VA 0x812000. Both globals are uninitialized BSS with no file byte.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r297am/cardA/evidence.py that performs one streaming TSV pass plus bounded PE seeks and emits all evidence in one file _r297am/cardA/result.txt. In that one run collect:
1. Every TSV row whose decoded operands contain the absolute token 0xb0cc1c. Classify the five reads and the one write; print each site verbatim and its ret-bounded body start, end, row count and inclusive byte count.
2. For each of the five read bodies, count operand-token references to 0xb0cb78, 0xb0c1c0, 0x6d1770 and 0x6d0a20; list every call or jmp row inside each body with the exact decoded rel32 target for E8 or E9 rows and mark indirect rows separately. Do not treat token-only endpoints as decoded edges.
3. Compute exact decoded E8 and E9 in-edges to 0x6d1770, 0x6d17b1, 0x6d0a20 and to each of the five read-body starts; print site address, bytes, mnemonic, operands and decoded target. Separately print operand-token endpoint hits for each target and explain discrepancies.
4. Print raw PE bytes at 0x6d177b as a28bccb000, at 0x6d17b8 as 8b0dbccb000, at 0x6d0782 as 8b0d1cccb000, and at 0x6d0081 as a31cccb000. Print raw dword hits in all PE sections for 0x6d1770 and 0x6d0a20 with virtual addresses; verify the three table addresses 0x7e195c, 0x7edfac, 0x7f108c and their +0x48 slots.
5. Controls: fake token 0xb0cc1d count, fake target 0x6d1771 count, fake target 0x6d0a21 count, result row count, sha256 of source TSV and PE, CR count and backtick count for result text.

Verdict discipline: choose H1 or H2 only from emitted output. Final files: _r297am/cardA/evidence.py, _r297am/cardA/result.txt, _r297am/cardA/SUMMARY_A.md with verdict, exact counts, byte anchors, controls, hashes and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
