# R323T audit card - independent recomputation of parent slots and downstream stores

You are a static reverse-engineering auditor on t628. Requested budget: 80 turns. Use one streaming TSV pass, bounded PE reads and bounded symbols.json reads. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Do not read the executor summaries before emitting your own numbers; derive everything from the raw corpus and produce one evidence script and one result file.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.
Symbols:
/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

Question A: do the parent-slot writes at 0x665ff9 and 0x66608e constitute two independently initialized parent slots with distinct vptr-write peers before the store pairs in body 0x6691ce..0x66b8ee? Decide H1 yes, H2 no shared slot peer and no split, or H3 undecidable. Emit exact write rows, strict ret bounds, base registers, immediates, count of decoded 0x6cc and 0x734 writes, count of direct E8 calls in the body, unique call targets, and count of call targets that are decoded slot writes.

Question B: do decoded direct-E8-reachable ret bodies from 0x477be0 or 0x477c15, depth at most 3, contain a 0x7e4e78 store to the same syntactic base as the 0x7e4db8 store at 0x477bf8? Decide H1 yes, H2 no such store, or H3 undecidable. Emit exact root rows, edge count, reached node count, ret-bounded reached node count, count of 0x7e4e78 stores in reached bodies, count of same-base pairs, indirect call or jmp rows in reached bodies, and PE anchors for 0x477bf8, 0x477c15 and 0x7c8e17.

Controls required in one output: all three hashes, row count, anchor presence, fake address 0x477c16 absent, fake address 0x66a9d7 absent, zero CR and zero backticks in all output files. Explicitly state positive and negative controls and whether each passed.

Final files: _r323/audit_t/evidence.py, _r323/audit_t/result.txt, _r323/audit_t/SUMMARY_AUDIT.md with verdicts A and B, exact counts, controls, hashes and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
