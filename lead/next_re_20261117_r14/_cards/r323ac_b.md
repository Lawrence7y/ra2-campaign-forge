# R323AC Card B - dominance of the tail-body esi establishment

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as reproducible evidence exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Use bounded TSV streaming and bounded PE reads only.

Question: inside the ret-bounded body 0x66d527..0x671e8b, does the single write 0x66d547 mov esi,ecx dominate all three tail accesses 0x66fe06, 0x66fe0c and 0x66fe26 in the decoded control-flow graph, or is there any entry edge that reaches a tail access without crossing that write? The distinguishing observation is the complete incoming-edge set of every basic block containing a tail access and whether each path from body entry crosses the writer block.

Hypotheses:
H1: 0x66d547 is the only write to esi in the body and its block dominates all three tail-access blocks.
H2: another write to esi exists in the body, or one tail-access block has an incoming edge bypassing the writer block.
H3: CFG reconstruction is ambiguous because of indirect branches or unresolved fallthrough, so dominance is not decidable from decoded rows alone.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.

Method and once-only evidence command: write ONE Python script at /home/t628/projects/ra2-campaign-forge/_r323/ac/cardB/evidence.py that streams the TSV once into a bounded list of the strict body rows, builds a basic-block CFG from decoded direct branches and fallthrough, and emits ALL output once to /home/t628/projects/ra2-campaign-forge/_r323/ac/cardB/result.txt. Do not make separate probe commands. Collect:
1. Print the exact body boundary rows, total decoded row count, and the row index of 0x66d547 and of each tail address.
2. Print every row whose first operand is esi and whose mnemonic writes a register (mov, lea, xor, add, sub, and, or, pop, inc, dec, neg, not, imul), with address, bytes, mnemonic, operands and row index. State the count.
3. Build blocks split on direct jmp, jcc, call, ret and on branch targets. Print block count, edge count, reachable block count from body entry, and the full incoming-edge list of each block containing a tail access. Print the dominator set of each tail-access block and an explicit boolean for whether the writer block is in each set.
4. Print all indirect call/jmp rows inside the body and state whether any unresolved indirect edge could bypass the writer.
5. Print 64-byte PE anchors at 0x66d547, 0x66fe06, 0x66fe0c, 0x66fe26 with file offsets and little-endian dword0.
6. Positive controls: exact rows for 0x66d547 bytes 8bf1, 0x66fe06 reading [esi+0x13e8] and 0x66fe26 writing [esi+0x13e8] must appear. Negative controls: fake addresses 0x66d548, 0x66fe07, 0x66fe27 must yield zero exact rows.
7. Controls: corpus sha256, row count, PE sha256, zero CR and zero backtick bytes in all output files. Report positive and negative controls explicitly.

Verdict discipline: choose H1, H2 or H3 only from emitted output. Dominance is a static CFG statement, not a dynamic execution-order claim. Final files: _r323/ac/cardB/evidence.py, _r323/ac/cardB/result.txt, _r323/ac/cardB/SUMMARY_B.md with verdict, exact counts, PE anchors, controls, hashes and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
