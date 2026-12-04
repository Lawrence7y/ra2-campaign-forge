# R317 Card C - game-side callers of A-tail 0x7c8e17 and immediate 0x140 meaning

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as reproducible evidence exists. Do not launch gamemd.exe. Use one streaming TSV pass plus bounded PE reads only; no whole-text detail disassembly.

Question: R318 established that three push 0x140 sites at 0x595d04, 0x595d78, 0x595ddb call A tail 0x7c8e17, which pushes 1 then forwards the callers value into allocator 0x7c9442 as [esp+4]. What game-side structure or operation does 0x140 size? Candidate H1: all three 0x140 pushes belong to the same enclosing function 0x595ce0 and feed one coherent call path, so 0x140 is a repeated fixed-size allocation for one object type. Candidate H2: the three pushes sit in distinct enclosing functions or distinct call paths separated by rets, so 0x140 is a coincidental size reused across unrelated operations. Discriminating observation: strict ret-delimited enclosing bodies for the three push sites, the set of direct callers to those enclosing functions, and the decoded instructions immediately following each push site up to the call to 0x7c8e17.

Corpus and anchors:
- /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
- /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.
- /home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

One-command evidence: write ONE Python script /home/t628/projects/ra2-campaign-forge/_r317/cardC/evidence.py that does one streaming TSV pass and bounded PE reads, printing everything to /home/t628/projects/ra2-campaign-forge/_r317/cardC/result.txt in one run. Collect:
1. hashes of PE, TSV, symbols and PE section anchors.
2. For each push site 0x595d04, 0x595d78, 0x595ddb: decode 32 rows before through 16 rows after with address, bytes, mnemonic, operands; report the exact push bytes, the next direct call target, and whether all rows between push and call are stack or register setup.
3. Strict ret-delimited enclosing body for each push site: find nearest preceding ret and nearest following ret, report body start, end, instruction count, byte span, and whether the three bodies are identical, overlap, or disjoint.
4. Direct E8/E9 xrefs in the whole TSV to each enclosing body start and to A tail 0x7c8e17; print every source address, total, and resolved target.
5. Exact-token census for 0x7c8e17 in operands across the whole TSV, classify call versus other, and negative controls target 0x7c8e18 and 0x7c8e16 zero call xrefs.
6. For each of the three push sites, report whether the same enclosing body contains any other push immediate value and list those values, so the 0x140 uniqueness is explicit.
7. Verdict H1 or H2 with controls: POS-C1 three push 0x140 bytes 6840010000 present at the stated addresses, POS-C2 each followed by direct call 0x7c8e17, NEG-C1 fake target 0x7c8e18 has zero direct call xrefs, NEG-C2 an unrelated address 0x595d05 does not decode as push 0x140.

Output files only under /home/t628/projects/ra2-campaign-forge/_r317/cardC/: evidence.py, result.txt, SUMMARY_C.md. No backticks, LF only, zero CR. All numbers measured. Do not modify any R14 file, gate, FACT_INDEX, board, ledger, lock, or existing repository file. Report requested versus actual turn count if available.
