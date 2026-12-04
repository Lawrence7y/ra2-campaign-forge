# R322 Card A - object identity of the 0x140 allocation from routine 0x595ce0

Role: static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as reproducible evidence exists. Do not launch gamemd.exe. Use one streaming TSV pass plus bounded PE and symbols reads only; no whole-text detail disassembly.

Question: routine 0x595ce0 writes value 0x7ed94c to stack slot [esp+0x18] at 0x595cf4 and allocates 0x140 bytes through 0x7c8e17. Is 0x595ce0 a constructor or initializer for the RTTI-identified class DynamicVectorClass<WIN32_FIND_DATAA*> that installs the derived vptr 0x7ed94c and delegates base construction to 0x5ad9f0 which installs base vptr 0x7ed92c. Candidate H1: yes, the body installs derived vptr 0x7ed94c, calls 0x5ad9f0 whose body writes base vptr 0x7ed92c, and the sole direct caller 0x596274 sits in a routine that operates on global instance pointer 0xabe154. Candidate H2: no, the 0x7ed94c store is not a vptr installation and the 0x5ad9f0 call is a generic helper. Discriminating observation: exact decoded rows for the 0x7ed94c and 0x7ed92c stores, the 0x5ad9f0 body vptr write, symbol-class mapping for both vtable addresses, and the caller context of 0x596274 including references to globals 0xabe154 and 0xabe150.

Corpus and anchors:
- /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
- /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.
- /home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

One-command evidence: write ONE Python script /home/t628/projects/ra2-campaign-forge/_r322/cardA/evidence.py that performs one streaming TSV pass, bounded PE reads and one symbols.json read, emitting everything to /home/t628/projects/ra2-campaign-forge/_r322/cardA/result.txt in one run. Collect:
1. sha256 of PE, TSV and symbols; PE section anchors; TSV physical row count.
2. Strict decoded body of 0x595ce0 from its exact start row to first ret inclusive, cap 160 rows, print every row with address, bytes, mnemonic and operands. Report instruction count, byte span, all outbound direct call targets in order, every immediate and global operand, and specifically the rows at 0x595cf4, 0x595cfc and 0x595d04.
3. Strict decoded body of 0x5ad9f0 from exact start to first ret inclusive, cap 96 rows, print every row. Report instruction count, byte span, the row writing 0x7ed92c to [esi], the conditional branch and the call to 0x7c8e17.
4. Exact-token census over the whole TSV for 0x7ed94c and 0x7ed92c: every hit with address, bytes, mnemonic and operands. Total counts.
5. Direct E8 and E9 xrefs in the whole TSV whose resolved target equals 0x595ce0, 0x5ad9f0, 0x596274 and 0x7c8e17; print source, mnemonic, bytes, target and total.
6. Strict decoded body of the smallest ret-bounded body containing 0x596274, from the preceding ret-exclusive boundary to the next ret inclusive, cap 160 rows, print every row. Report all references to globals 0xabe154 and 0xabe150 with address, bytes, mnemonic, operands and read or write classification.
7. From symbols.json, map both vtable_va values 0x7ed94c and 0x7ed92c to class names, bases and vfuncs; report exact JSON fields. Also check whether any other class has either vtable_va.
8. Bounded PE reads: 32 raw bytes at file offsets corresponding to VAs 0x595cf4, 0x5ad9f0 and 0x5ad9f8, using pefile section mapping only.
9. Verdict H1 or H2 with explicit controls: POS-A1 the 0x7ed94c store row exists at 0x595cf4; POS-A2 the 0x7ed92c store row exists in the 0x5ad9f0 body; POS-A3 symbols.json maps 0x7ed94c to DynamicVectorClass<WIN32_FIND_DATAA*> and 0x7ed92c to VectorClass<WIN32_FIND_DATAA*>; NEG-A1 the 0x595ce0 body contains zero direct HeapAlloc IAT calls; NEG-A2 fake vtable addresses 0x7ed94d and 0x7ed92d have zero exact-token hits.

Output files only under /home/t628/projects/ra2-campaign-forge/_r322/cardA/: evidence.py, result.txt, SUMMARY_A.md. No backticks, LF only, zero CR. All numbers measured. Do not modify any R14 file, gate, FACT_INDEX, board, ledger, lock or existing repository file. Report requested versus actual turn count if available.
