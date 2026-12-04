# R317 Card A - 12-byte record lifecycle and bound globals 0x87cb98/0x87cb9c

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as reproducible evidence exists. Do not launch gamemd.exe. Do not disassemble the whole .text with detail=True. Use one streaming TSV pass plus bounded PE reads only.

Question: the 12-byte record pattern near 0x87cba4 has pending status: are the bound globals 0x87cb98 and 0x87cb9c static writers in the binary, or read-only thresholds? Candidate H1: at least one of the two globals has a static immediate writer (mov dword ptr [global], imm or similar) in the decoded instruction stream, so the bound is configurable from code. Candidate H2: both globals are read-only in the decoded stream; no code writes them, so any value is external or zero-fill only. Discriminating observation: an exact-token census over the whole decoded TSV for both global addresses, classifying each hit as read/write, plus a raw-byte LE32 scan of the PE for each address validated as instruction starts, plus section and raw-vs-virtual disposition from the PE headers.

Corpus and anchors:
- /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
- /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000 x86.
- /home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

One-command evidence: write ONE Python script /home/t628/projects/ra2-campaign-forge/_r317/cardA/evidence.py that does a single streaming TSV pass and bounded PE reads, printing everything to /home/t628/projects/ra2-campaign-forge/_r317/cardA/result.txt in one run. Collect:
1. sha256 of PE, TSV, symbols; PE section table with VirtualAddress, VirtualSize, SizeOfRawData, PointerToRawData.
2. For each global 0x87cb98, 0x87cb9c, 0x87cba4: section name, RVA, file offset, whether raw-backed or virtual-only zero fill, 16 bytes at the file offset when raw-backed.
3. Exact-token census over whole TSV for each of the three addresses: every hit address, bytes, mnemonic, operands. Classify operand role: write if the global is the destination of mov/add/sub/inc/dec/or/and/xor/pop/xchg, otherwise read. Negative controls fake addresses 0x87cb99, 0x87cb9d, 0x87cba5 must have zero exact operand-token hits.
4. Raw LE32 byte hits of each global address across the whole PE mapped back to virtual addresses, then capstone-validate each hit as an instruction start and mark whether that exact address is a decoded row in the TSV. Distinguish real operand references from encodings embedded inside other instructions.
5. Decoded window around 0x87cba4: all TSV rows from the closest lower row to 0x87cba4 minus 16 through 0x87cba4 plus 64, cap 120 rows, with address, bytes, mnemonic, operands, so the 12-byte record context is explicit.
6. Direct call and jump xrefs in the TSV to any function that writes these globals, if any; report exact source addresses and total.
7. Verdict H1 or H2 from emitted output only, with explicit positive and negative controls: POS-A1 at least one known reference to each real global in the TSV, POS-A2 PE section disposition present, NEG-A1 fake globals zero, NEG-A2 raw-byte hits validated or explicitly zero.

Output files only under /home/t628/projects/ra2-campaign-forge/_r317/cardA/: evidence.py, result.txt, SUMMARY_A.md. No backticks, LF only, zero CR. All numbers measured, never estimated. Do not modify any R14 file, gate, FACT_INDEX, board, ledger, lock, or existing repository file. Report requested versus actual turn count if available.
