# R317 Card B - callers of callback installer 0x7d06be and sibling thunk consumers

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as reproducible evidence exists. Do not launch gamemd.exe. Use one streaming TSV pass plus bounded PE and symbols reads only; no whole-text detail disassembly.

Question: the callback setter 0x7d06be was shown to have zero direct callers and its only write is a caller stack argument at 0x7d06d2. What is its reachability and what are the sibling consumers at 0x7d1063 and 0x7d33df? Candidate H1: 0x7d06be is reachable by indirect call or jump through a materialized code pointer, and 0x7d1063/0x7d33df are genuinely distinct wrappers with distinct gate globals. Candidate H2: 0x7d06be has no static route at all in the decoded stream, while 0x7d1063 and 0x7d33df are simple direct callers of thunk 0x7d06e8 gated by global 0xb782c4, not installers. Discriminating observation: exact xrefs by direct E8/E9 and by raw LE32 dword materialization for 0x7d06be, plus strict decoded bodies of 0x7d1063 and 0x7d33df up to first ret with all global operands and call targets.

Corpus and anchors:
- /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
- /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.
- /home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

One-command evidence: write ONE Python script /home/t628/projects/ra2-campaign-forge/_r317/cardB/evidence.py that performs one streaming TSV pass and bounded PE reads, emitting everything to /home/t628/projects/ra2-campaign-forge/_r317/cardB/result.txt in one run. Collect:
1. hashes of PE, TSV, symbols; PE sections with VA, RVA, raw size, pointer.
2. Exact decoded bodies of 0x7d06be, 0x7d1063, 0x7d33df, and 0x7d06e8: from exact start row through first ret inclusive, cap 96 rows each, print every row with address, bytes, mnemonic, operands, plus row count and byte span.
3. All direct E8/E9 xrefs in the TSV whose resolved target equals 0x7d06be, 0x7d1063, 0x7d33df, 0x7d06e8; print source addresses, bytes, computed target, total.
4. Raw LE32 dword hits of each of those four addresses across the whole PE, mapped to virtual addresses, capstone-validated as instruction starts, and checked against TSV rows; report which hits are real operand references versus embedded encodings.
5. Global operand census in the strict bodies of 0x7d1063 and 0x7d33df: every absolute dword global address referenced, with mnemonic and operands, and whether the reference is a read or write.
6. Exact-token census over the whole TSV for 0xb782c4, 0xb782c8: every hit with address, bytes, mnemonic, operands; classify read or write; negative controls 0xb782c5, 0xb782c9 zero hits.
7. Verdict H1 or H2 with explicit controls: POS-B1 known thunk call from 0x7c9461 to 0x7d06e8 present, POS-B2 known global 0xb782c8 hit count at least 4, NEG-B1 fake global addresses zero, NEG-B2 direct E8/E9 to 0x7d06be zero if H2 holds.

Output files only under /home/t628/projects/ra2-campaign-forge/_r317/cardB/: evidence.py, result.txt, SUMMARY_B.md. No backticks, LF only, zero CR. All numbers measured. Do not modify any R14 file, gate, FACT_INDEX, board, ledger, lock, or existing repository file. Report requested versus actual turn count if available.
