# R322 Card B - structure consumed by the 12-byte count family

Role: static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as reproducible evidence exists. Do not launch gamemd.exe. Use one streaming TSV pass plus bounded PE and symbols reads only; no whole-text detail disassembly.

Question: the on-disk globals 0x87cb98 and 0x87cb9c are fixed bounds and 0x87cba4 is a count. In code at 0x7d4b0f, 0x7d4b15, 0x7d5952, 0x7d5958, 0x7d5976 and 0x7d597c these three are read together, while consumers at 0x7d4b92 and 0x7d5a2e multiply the count by 3 and then by 4 and compare a pointer plus 0xc against base plus count times 12. Is this a fixed 10-element table of 12-byte records with first-dword key lookup. Candidate H1: yes, count 0x87cba4 is a record count with 12-byte stride, helper 0x7d4b92 compares [edx+4] as the key and helper 0x7d5a2e compares [edx] as the key, and the two helpers have exactly two and one direct callers. Candidate H2: no, the 12-byte stride is a coincidence and no local first-dword key lookup occurs. Discriminating observation: decoded arithmetic and key-comparison rows inside the two helper bodies, exact-token census for the three globals, direct caller sets for both helpers, and on-disk PE dwords at the three globals.

Corpus and anchors:
- /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
- /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.
- /home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

One-command evidence: write ONE Python script /home/t628/projects/ra2-campaign-forge/_r322/cardB/evidence.py that performs one streaming TSV pass, bounded PE reads and one symbols.json read, emitting everything to /home/t628/projects/ra2-campaign-forge/_r322/cardB/result.txt in one run. Collect:
1. sha256 of PE, TSV and symbols; PE section anchors; TSV physical row count.
2. Strict decoded bodies of 0x7d4b92 and 0x7d5a2e from exact start to first ret inclusive, cap 96 rows each, print every row with address, bytes, mnemonic and operands. Report instruction count, byte span, rows implementing count times 3 then times 4, pointer plus 0xc, key comparison [edx+4] versus [edx], and final return values.
3. Exact-token census over the whole TSV for 0x87cb98, 0x87cb9c and 0x87cba4: every hit with address, bytes, mnemonic, operands and read or write classification. Fake-address controls 0x87cb99, 0x87cb9d and 0x87cba5 must have zero hits.
4. Direct E8 and E9 xrefs in the whole TSV whose resolved target equals 0x7d4b92 or 0x7d5a2e; print source, mnemonic, bytes, target and total.
5. Strict decoded body of the routine containing 0x7d48de from the preceding ret-exclusive boundary through 0x7d48de inclusive, cap 48 rows, print every row. Report whether the operation at 0x7d48de reads the count, computes the same 12-byte stride, and then writes a field at [eax+8].
6. Bounded PE reads: aligned 32-byte windows at VAs 0x87cb98 and 0x87cba0 using pefile section mapping, and little-endian dwords at 0x87cb98, 0x87cb9c, 0x87cba0 and 0x87cba4.
7. From symbols.json, confirm whether any class vtable, COL or type descriptor equals any of the four dword values read from those globals; report zero or exact matches.
8. Verdict H1 or H2 with explicit controls: POS-B1 both helper bodies have the lea ecx,[ecx+ecx*2] and lea ecx,[edx+ecx*4] stride pattern; POS-B2 one helper compares [edx+4] and the other compares [edx]; NEG-B1 zero decoded writes to all three globals; NEG-B2 fake neighboring addresses have zero exact-token hits.

Output files only under /home/t628/projects/ra2-campaign-forge/_r322/cardB/: evidence.py, result.txt, SUMMARY_B.md. No backticks, LF only, zero CR. All numbers measured. Do not modify any R14 file, gate, FACT_INDEX, board, ledger, lock or existing repository file. Report requested versus actual turn count if available.
