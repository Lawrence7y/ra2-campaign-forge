# R297AI Card B - vtable class family and the +0x2d flag write sites

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as a reproducible result exists. Do not launch gamemd.exe. Do not use whole-.text detail disassembly.

Question: do the three .rdata vtables 0x7e195c, 0x7edfac and 0x7f108c represent separate object constructors that nevertheless share one event-dispatch convention based on byte offset 0x2d? H1: the write sites target unrelated offsets or use unrelated tables, so there is no shared class family. H2: all three tables share slot 0 equal to 0x6d1770 and slot +0x48 equal to 0x6d0a20, while byte 0x2d is written by a small closed set of ret-bounded bodies using 0x723ea0 or 0x723eb0 or direct stores. The distinguishing observation is the exact TSV census of the three table addresses and of +0x2d byte writes with their containing ret-bounded bodies, plus the raw PE table bytes.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r297ai/cardB/evidence.py that performs a single streaming TSV pass plus bounded PE seeks and emits all evidence in one file _r297ai/cardB/result.txt. In that one run collect:
1. For each of the three vtable addresses 0x7e195c, 0x7edfac and 0x7f108c, print every TSV row whose operands contain the token, and every whole-file raw little-endian dword hit in the PE mapped to section and image VA. For each hit site, print the eight surrounding PE bytes. Counts must match between TSV immediate rows and .text raw dword hits.
2. For each of those four write site addresses 0x40d1bc, 0x40d29b, 0x5bda68, 0x5be0b4 plus 0x6922cb and 0x6cfe6e, print the containing ret-bounded body start, end, row count and every instruction row within eight rows of the site. State the written vtable value and destination form.
3. For each of 0x7e195c, 0x7edfac and 0x7f108c, print raw bytes at slot +0, +4, +0x48 and +0x4c from PE and decode as image VAs. Then print the first sixteen real instructions and ret boundary of the bodies at 0x6d1770 and 0x6d0a20, using the ret boundary after those entries.
4. Search all TSV rows for byte stores to offset 0x2d. Print every row whose mnemonic is mov and whose operands match byte ptr with + 0x2d, grouped by exact destination base. Also print every exact decoded E8 edge to 0x723ea0 and 0x723eb0 and count them. Print PE byte anchor at 0x723ea2 and 0x723eb2 for the boolean stores.
5. Controls: fake table addresses 0x7e195d, 0x7edfad, 0x7f108d must have zero TSV operand hits and zero raw dword hits; fake byte-store offset 0x2e rows must be counted separately and not mixed into the 0x2d set; print both source sha256, result row count, CR count and backtick count for result text.

Verdict discipline: choose H1 or H2 only from emitted output. Do not infer runtime object identity, constructor ordering or live table selection. Final files: _r297ai/cardB/evidence.py, _r297ai/cardB/result.txt, _r297ai/cardB/SUMMARY_B.md with verdict, exact counts, byte anchors, controls, hashes and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
