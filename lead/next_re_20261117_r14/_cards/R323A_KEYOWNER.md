# R323 Card A - key field ownership for the 12-byte record helpers

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as a reproducible result exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Use bounded PE byte reads, the decoded TSV and symbols.json only.

Game code question: the helpers 0x7d4b92 and 0x7d5a2e walk a 10 by 12 byte table whose globals are 0x87cb98=3, 0x87cb9c=7, 0x87cba0=120 and 0x87cba4=10. One helper compares key [edx+4], the other compares key [edx]. Which caller body owns the table, and can offsets 0 and 4 be identified as two distinct key fields from static evidence alone?

Distinguishing observation: if H1, all three direct call sites 0x7d48bd, 0x7d4a7b and 0x7d5903 lie in bodies that load the same table base and count from 0x87cba0 and 0x87cba4, use the same 12-byte stride, and contain writes or reads of offsets 0 and 4 that are consistent with two key fields. If H2, the call sites use different bases, different counts, different strides, or offsets 0 and 4 are not used as keys.

Hypotheses:
H1: the three call sites share one owning body or one tightly linked caller family for the 10 by 12 table, and the two compared dwords are field 0 and field 4 of each record.
H2: no shared owner or key-field interpretation follows from the static evidence.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.
Symbols:
/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r323/cardA/evidence.py that performs a single streaming TSV pass plus bounded PE and symbols reads, emitting all evidence in one file /home/t628/projects/ra2-campaign-forge/_r323/cardA/result.txt. In that one run collect:
1. exact raw-rel32 E8 in-edge census for 0x7d4b92 and 0x7d5a2e, listing every source address and total count; also list every exact operand-token hit for both helper addresses and identify hits outside their own strict bodies.
2. strict ret-delimited body for each of the three call sites 0x7d48bd, 0x7d4a7b and 0x7d5903: start at the instruction after the nearest preceding c3 ret, stop at the first following c3 ret, cap at 256 decoded rows per body, print every row and a cap_hit flag.
3. argument provenance for each call: in the 32 rows before the call list every write to argument registers or stack slots used by the call, then state whether the base pointer and count trace to 0x87cba0 and 0x87cba4 or to another source. Count exact operand-token hits for 0x87cb98, 0x87cb9c, 0x87cba0, 0x87cba4 and fake neighbors 0x87cb99, 0x87cb9d, 0x87cba1, 0x87cba5.
4. inside each caller body enumerate every instruction whose operand contains +0, +4 or +8 with a base register, and every lea with scale 3 or 4; identify which offsets are written versus read.
5. symbols.json lookup for any class, vfunc, COL or type descriptor address equal to the helper addresses or the four globals; print matches or zero matches. Bounded PE reads of 32 bytes at the file offsets for the helper entries, the three call sites and the four globals; print hex and assert VA minus 0x400000 mapping. If strings or imported functions are referenced in the bodies, resolve them with bounded PE reads and print the exact address and text.
6. controls: known real edge 0x595cef to 0x5ad9f0 must be present; fake targets 0x7d4b93, 0x7d5a2f and 0x87cba5 must have zero exact in-edges or zero exact operand-token hits as appropriate; print PE hash, TSV hash, symbols hash, corpus row count, result CR count and result backtick count.

Positive controls: helper entries decode in TSV, each PE anchor read returns 32 bytes, symbols.json parses, known real edge exists. Negative controls: fake addresses are zero, result has zero CR and zero backticks. Verdict discipline: choose H1 or H2 only from emitted output. No runtime claim, no object lifetime claim beyond static instructions. Final files: _r323/cardA/evidence.py, _r323/cardA/result.txt, _r323/cardA/SUMMARY_A.md with verdict, exact counts, anchors, controls, hashes and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
