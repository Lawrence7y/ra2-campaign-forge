# R297AM Card B - vtable slot zero writer families

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as a reproducible result exists. Do not launch gamemd.exe. Do not use whole-.text detail disassembly. Do not edit gate files, FACT_INDEX, CR invariants or the four pieces.

Question: do the three raw-dword-discovered vtable slot zero writer families form one shared construction pattern or several disjoint families? The sites are 0x7e195c with four immediate stores, 0x7edfac with two immediate stores, and 0x7f108c with one immediate store. H1: all three families store the same object offset and the containing bodies share the same decoded caller structure, so one repeating family is supported. H2: the stores use different object bases or offsets, or their ret-bounded bodies and exact decoded in-edges are disjoint, so several families are supported. The distinguishing observation is a single corpus and PE pass that emits each store row, the displacement from its byte encoding, ret-bounded body boundaries, exact decoded E8 and E9 in-edges to each body start, the exact caller body references to 0xb0cc1c, 0xb0cb78, 0xb0c1c0 and the three vtable literals, and raw dword hit counts for slot zero and slot plus 0x48.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000. Use section-aware PE seeking only.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r297am/cardB/evidence.py that performs one streaming TSV pass plus bounded PE seeks and emits all evidence in one file _r297am/cardB/result.txt. In that one run collect:
1. Every TSV row whose operands contain any of the absolute tokens 0x7e195c, 0x7edfac, 0x7f108c. Print each row verbatim, classify store versus other, and decode the immediate bytes from the instruction byte string to confirm the little-endian dword.
2. For each store site, print the ret-bounded body start, end, row count, inclusive byte count, and the full body capped at 40 rows. Decode the ModRM displacement from the raw bytes and report the base register or absolute form plus offset 0x5518 or 0, as seen from the operand tokens.
3. Across all TSV rows compute exact decoded E8 and E9 in-edges to each body start and each store site; print site address, bytes, mnemonic, operands and decoded target. Separately print operand-token endpoint hits and explain discrepancies. Do not count token hits as decoded edges.
4. For each exact caller site, compute its containing ret-bounded body and count references to 0xb0cc1c, 0xb0cb78, 0xb0c1c0, 0x7e195c, 0x7edfac and 0x7f108c. Print the exact site list rather than a prose summary.
5. Scan every PE section for raw little-endian dwords 0x7e195c, 0x7edfac, 0x7f108c, 0x6d1770, 0x6d0a20 and the three plus-0x48 slot addresses 0x7e19a4, 0x7edff4, 0x7f10d4; print virtual addresses and counts. Controls: fake tokens 0x7e195d, 0x7edfad, 0x7f108d must each have zero TSV rows; print source sha256, result row count, CR count and backtick count for result text.

Verdict discipline: choose H1 or H2 only from emitted output. Final files: _r297am/cardB/evidence.py, _r297am/cardB/result.txt, _r297am/cardB/SUMMARY_B.md with verdict, exact counts, byte anchors, controls, hashes and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
