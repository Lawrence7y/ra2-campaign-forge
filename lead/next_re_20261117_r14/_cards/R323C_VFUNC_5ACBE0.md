# R323C Card A - full binding of the derived vector slot +8 target 0x5acbe0

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as a reproducible result exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Use bounded PE byte reads, the decoded TSV and symbols.json only.

Game code question: at 0x595d5f and 0x595dc2 the routine 0x595ce0 calls dword ptr [reg+8] on derived vptr 0x7ed94c, whose PE raw slot +8 is e0 cb 5a 00 targeting 0x5acbe0. The base vtable 0x7ed92c uses a0 ca 5a 00 targeting 0x5acaa0 at the same slot. What exactly does 0x5acbe0 do, what does it call and allocate, and is the base slot +8 target 0x5acaa0 the plain VectorClass<WIN32_FIND_DATAA*> copy or assign counterpart rather than operator==?

Distinguishing observation: H1 if the strict ret-bounded body of 0x5acbe0 reads a source vector fields [arg+4]/[arg+8], writes to a destination object, calls the allocator 0x7c8e17 or a copy helper, and differs structurally from the plain equality routine 0x5aca60 while the base target 0x5acaa0 performs the same field-copy pattern without the derived bookkeeping byte; H2 if 0x5acbe0 does not mutate a destination or is actually a comparison, or if 0x5acaa0 is also an equality-style routine. An inconclusive body boundary means report INSUFFICIENT, never guess.

Hypotheses:
H1: 0x5acbe0 is a mutating copy or assignment implementation for DynamicVectorClass<WIN32_FIND_DATAA*>; 0x5acaa0 is the base VectorClass<WIN32_FIND_DATAA*> mutating copy or assign at slot +8. Slot +4 0x5aca60 remains element-wise equality for both classes.
H2: 0x5acbe0 or 0x5acaa0 is not a mutating copy or assign, or their roles cannot be separated from the bytes.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.
Symbols:
/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r323c/cardA/evidence.py that performs a single streaming TSV pass plus bounded PE and symbols reads, emitting all evidence in one file /home/t628/projects/ra2-campaign-forge/_r323c/cardA/result.txt. In that one run collect:
1. exact operand-token census for 0x5acbe0, 0x5acaa0 and 0x5aca60: every hit address with bytes, mnemonic and operands; raw-rel32 E8 and E9 in-edges and their source addresses with counts; fake neighbors 0x5acbe1, 0x5acaa1, 0x5aca61 must be zero.
2. strict ret-delimited bodies starting at 0x5acbe0, 0x5acaa0 and 0x5aca60, cap 220 decoded rows per body; print all rows, with explicit boundaries at first c3 or c20400 ret, and flag any body that exceeds the cap.
3. within each body, enumerate every read/write displacement to ecx, eax, edx or stack args; every call target direct or indirect; every immediate allocation size; every conditional branch; state whether the body mutates a destination object and whether it performs element-wise comparison. Compare the three bodies field by field.
4. all direct callers of 0x5acbe0 and 0x5acaa0 from the E8 census, with 20 instructions of context around each call site; identify whether the source object pointer and destination object pointer are local, heap or stack derived.
5. PE bounded reads of 32 bytes at file offsets of 0x5acbe0, 0x5acaa0, 0x5aca60, 0x7ed94c+8 and 0x7ed92c+8; assert VA minus 0x400000 mapping. symbols.json exact lookup for 0x5acbe0, 0x5acaa0, 0x5aca60, 0x7ed94c and 0x7ed92c, including class names, vfunc_count and all vfunc addresses.
6. controls: print PE hash, TSV hash, symbols hash, corpus row count, result CR count and result backtick count. Known call sites 0x595d5f and 0x595dc2 must be present as E8 or operand tokens for 0x5acbe0; fake neighbors must be zero.

Positive controls: TSV decodes the three entries, PE anchors return 32 bytes, symbols JSON parses, known 0x595d5f and 0x595dc2 call sites exist, fake neighbors zero. Negative controls: fake addresses zero, result zero CR and zero backticks. Verdict discipline: choose H1 or H2 only from emitted output. No runtime claim, no naming beyond static evidence. Final files: _r323c/cardA/result.txt, _r323c/cardA/SUMMARY_A.md with verdict, exact counts, anchors, controls, hashes and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
