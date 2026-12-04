# R297AI Card A - event flag thunks and their shared virtual target

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as a reproducible result exists. Do not launch gamemd.exe. Do not use whole-.text detail disassembly.

Question: are 0x723ea0 and 0x723eb0 two independent handlers, or two thin wrappers that differ only by the boolean stored at object offset 0x2d and then share one virtual call through vtable slot +0x48? H1: the two bodies are unrelated handlers with distinct callees or unrelated field writes. H2: each body is at most five instructions, writes only [ecx+0x2d] with imm 1 and 0 respectively, loads [ecx] and jumps through the same vtable offset +0x48, with no other memory writes or direct calls in either body. The distinguishing observation is the full ret-bounded body of each thunk, the cached vtable byte anchors and the exact decoded E8/E9 in-edge census for both thunks.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r297ai/cardA/evidence.py that performs a single streaming TSV pass plus bounded PE seeks and emits all evidence in one file _r297ai/cardA/result.txt. In that one run collect:
1. For each thunk 0x723ea0 and 0x723eb0, print the ret-bounded body: previous ret address, start after it, first ret at or after the entry, every instruction row with address, raw bytes, mnemonic and operands. Count all memory writes and direct E8 or E9 calls inside each body.
2. Print PE byte anchors at 0x723ea0, 0x723ea2, 0x723ea6, 0x723eb0, 0x723eb2 and 0x723eb6 with image VA and raw bytes; decode each anchor from those bytes and verify the observed mnemonics and operands.
3. Across the whole TSV, gather all exact decoded E8 and E9 edges to 0x723ea0 and to 0x723eb0. Use raw rel32 from bytes plus instruction length, require operand to equal the computed target hex, and print caller address, bytes, mnemonic and operands plus the count for each target. Also print every TSV row whose operands contain either target token.
4. From PE .rdata at 0x7e195c, 0x7edfac and 0x7f108c, print the raw eight bytes at slot +0 and slot +0x48, and decode both dwords as image VAs. Verify slot +0 equals 0x6d1770 and slot +0x48 equals 0x6d0a20 for all three. For each of 0x6d1770, 0x6d0a20, 0x723ea0 and 0x723eb0, print the count of exact decoded E8 and E9 in-edges over the whole TSV; 0x6d1770 and 0x6d0a20 are expected to have zero such edges.
5. Controls: fake target 0x723ea1 and 0x723eb1 must have zero exact decoded E8 and E9 edges; a positive decode control must decode bytes e8f1600000 at 0x40100a to call 0x407100; a negative PE control must find byte 0x8b at 0x6d024e not c3. Print both source sha256, result row count, CR count and backtick count for result text.

Verdict discipline: choose H1 or H2 only from emitted output. Do not claim runtime values, object identity or which concrete vtable is in use. Final files: _r297ai/cardA/evidence.py, _r297ai/cardA/result.txt, _r297ai/cardA/SUMMARY_A.md with verdict, exact counts, byte anchors, controls, hashes and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
