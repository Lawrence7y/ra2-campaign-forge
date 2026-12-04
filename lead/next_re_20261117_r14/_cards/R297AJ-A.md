# R297AJ Card A - virtual method 0x6d0a20 and the 0x2d flag contract

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as a reproducible result exists. Do not launch gamemd.exe. Do not use whole-.text detail disassembly. Do not edit gate files, FACT_INDEX or CR invariants.

Question: what state does the shared virtual method at 0x6d0a20 expect from byte [this+0x2d], and does it read or write that byte? H1: the body reads [this+0x2d] to branch on the flag, with a bounded set of reads and no write to that offset. H2: the body writes [this+0x2d] or uses a different field convention, with no read at +0x2d. The distinguishing observation is the full ret-bounded body decoded from PE bytes, its complete field read/write census at offset 0x2d, and its entry-to-ret control flow with branch targets.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r297aj/cardA/evidence.py that performs one streaming TSV pass plus bounded PE seeks and emits all evidence in one file _r297aj/cardA/result.txt. In that one run collect:
1. Identify the ret-bounded body containing 0x6d0a20 from the TSV: previous ret, entry after it, first ret at or after the entry, all rows with address, raw bytes, mnemonic and operands. Print exact row count and byte span. Verify the body first byte and ret byte from PE raw offsets.
2. Decode every instruction in the body from PE raw bytes with capstone detail on this small window only. Print address, raw bytes, mnemonic, operands, and for all memory operands print base register, index, displacement and access direction derived from the idioms mov reg,[base+disp] as read and mov [base+disp],reg or imm as write. Count all accesses whose displacement is 0x2d, split into reads versus writes, and list their addresses and mnemonics. Also count accesses at offsets 0x0, 0x8, 0xc and 0x5518.
3. Print all direct E8/E9 calls inside the body with exact decoded targets, all indirect FF calls with operand, and all conditional or unconditional jumps with exact target addresses. Resolve whether every conditional jump target lies inside the body. Print a compact control-flow listing sufficient to see where the 0x2d read, if any, is used.
4. Across the whole TSV, print exact decoded E8/E9 in-edge count to 0x6d0a20 and list every caller address and bytes; also list all TSV operand rows mentioning 0x6d0a20. Cross-check PE raw little-endian dword occurrences of 0x6d0a20 in executable sections against the TSV operand rows.
5. Controls: positive decode control bytes e8f1600000 at 0x40100a must decode to call 0x407100; negative PE control byte at 0x6d024e must be 0x8b not c3; fake entry 0x6d0a21 must have zero exact decoded E8/E9 in-edges. Print both source sha256, result row count, CR count and backtick count for result text.

Verdict discipline: choose H1 or H2 only from emitted output. Do not claim runtime values, live object identity or which concrete vtable is selected. Final files: _r297aj/cardA/evidence.py, _r297aj/cardA/result.txt, _r297aj/cardA/SUMMARY_A.md with verdict, exact counts, byte anchors, controls, hashes and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
