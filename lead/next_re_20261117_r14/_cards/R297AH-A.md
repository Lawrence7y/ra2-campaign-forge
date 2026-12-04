# R297AH Card A - parent entry and sibling calls of 0x5be0a8

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as a reproducible result exists. Do not launch gamemd.exe. Do not use whole-.text detail disassembly.

Question: the guarded call at 0x5be0a8 calls 0x5be9b0, which installs three vtables. Is 0x5be0a8 inside one large event-subscriber registration function, or is it a small shared constructor dispatcher reached from several parents? H1: the call sits in a bounded function with a single entry, a cut-down registration body of at most about 80 instructions whose dominant work is the three-vtable install, and several distinct direct E8 callers. H2: the call sits inside a large ret-bounded body of more than 300 instructions with many field writes and allocator calls, and has zero decoded direct E8 callers, so the three-vtable install is one step of a larger load or setup path rather than a dedicated dispatcher. The distinguishing observation is the exact ret boundary around 0x5be0a8, the decoded E8/E9 in-edge census to its body start, and the local call and write census around 0x5be0a8.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r297ah/cardA/evidence.py that performs a single streaming TSV pass plus bounded PE seeks, emitting all evidence in one file _r297ah/cardA/result.txt. In that one run collect:
1. the ret-bounded body containing 0x5be0a8, starting at the function start after the previous ret and ending at the first ret at or after 0x5be0a8. Print start, end, row count, byte count from PE offsets. Print the full instruction rows from body start through 0x5be0a8, then the 40 rows after 0x5be0a8 including the two vptr stores at 0x5be0ad and 0x5be0b4.
2. exact decoded E8 and E9 edges whose target equals the body start, and whose target equals 0x5be0a8 itself, over the whole TSV. Use raw rel32 from the bytes plus instruction length, require the TSV operand to equal the computed target hex, and print caller address, bytes, mnemonic and operands for each. Report counts for both targets.
3. for the body containing 0x5be0a8, count all E8 direct calls and all indirect FF / D0-FF register or memory calls within the body; report totals and split the first 40 instructions after the body start versus the rest. Count memory writes whose destination is based on ebp, ecx, edi or esi in that body.
4. PE byte anchors: read 8 bytes at 0x5be0a8, 0x5be0ad, 0x5be0b4 and the ret boundary; show raw bytes and image VA. Confirm the bytes at 0x5be0a8 are e803090000 and decode to call 0x5be9b0.
5. controls: fake targets body start plus 1 and 0x5be0a9 must have zero exact decoded E8 and E9 edges; print both PE and TSV sha256, result row count, CR count and backtick count for result text.

Positive controls: the 0x5be0a8 E8 row and the two vptr store rows must appear. Negative controls: fake targets zero hits. No guessed numbers. Verdict discipline: choose H1 or H2 only from emitted output. Do not claim runtime values, object identity or guard truth. Final files: _r297ah/cardA/evidence.py, _r297ah/cardA/result.txt, _r297ah/cardA/SUMMARY_A.md with verdict, exact counts, PE anchors, controls, hashes and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
