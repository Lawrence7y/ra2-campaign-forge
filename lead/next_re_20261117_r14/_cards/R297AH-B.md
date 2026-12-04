# R297AH Card B - event id dispatch for 0x11c7 and 0x11c8

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as a reproducible result exists. Do not launch gamemd.exe. Do not use whole-.text detail disassembly.

Question: the two reader bodies pass event ids 0x11c7 and 0x11c8 to an indirect virtual call through global 0xac4b80. Is there a static handler table in .rdata that maps those ids to methods, or are the ids consumed by a direct compare dispatch chain? H1: a .rdata table indexed by these ids contains function pointers, with PE bytes and code cross-references proving the mapping. H2: a direct compare and branch chain consumes the ids, indexes a structure table by a runtime field, has no .rdata pointer table keyed by the ids, and the concrete handler identity remains unresolved-static. The distinguishing observation is the exact decoded cmp and jne chain around 0x6d1770, the load addresses and stride, the full TSV census of rows mentioning 0x11c7 or 0x11c8, and a PE byte scan for dword values 0x11c7 and 0x11c8.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r297ah/cardB/evidence.py that performs a single streaming TSV pass plus bounded PE scans, emitting all evidence in one file _r297ah/cardB/result.txt. In that one run collect:
1. every TSV row whose operands contain token 0x11c7 or 0x11c8, with address, bytes, mnemonic and operands; report exact counts per token.
2. the bounded code region from 0x6d1770 through its c2 ret, printing every row. Mark the two cmp immediates, the two jne targets, the global loads from 0xb0cc1c and 0xb0cb78, the bounds check against 0x19, the lea shl add sequence computing 0xb0c1c0 plus index times 0x60, the byte test at offset 0x2d, and the direct call at 0x6d17a7 and any further call in the second branch.
3. decoded direct E8 and E9 edges whose target is 0x6d1770 or the start of the function containing 0x6d1770; report exact counts and callers.
4. PE byte scan over the whole file for little-endian dword 0x11c7 and 0x11c8, mapping each file offset to image VA; report count and VA list for each, and state whether any hit lies in .rdata followed by a code pointer.
5. PE byte anchors: read 12 bytes at 0x6d1774, 0x6d17b1, 0x6d1780, 0x6d1796 and 0x6d17a7, showing raw bytes and image VA. Confirm 3dc7110000 at 0x6d1774 and 3dc8110000 at 0x6d17b1.
6. controls: fake tokens 0x11c6 and 0x11c9 must have zero TSV operand hits; fake compare bytes at 0x6d1775 must be c7 not 3d; print both PE and TSV sha256, result row count, CR count and backtick count for result text.

Positive controls: the two cmp rows and the two push rows must appear. Negative controls: fake tokens zero hits. No guessed numbers. Verdict discipline: choose H1 or H2 only from emitted output. Do not claim runtime values, object identity or handler identity. Final files: _r297ah/cardB/evidence.py, _r297ah/cardB/result.txt, _r297ah/cardB/SUMMARY_B.md with verdict, exact counts, PE anchors, controls, hashes and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
