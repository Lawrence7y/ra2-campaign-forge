# R297AK Card B - decoded caller chains and vptr store sites for flag writers

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as a reproducible result exists. Do not launch gamemd.exe. Do not use whole-.text detail disassembly. Do not edit gate files, FACT_INDEX or CR invariants.

Question: do the thin 0x2d flag wrappers 0x723ea0 and 0x723eb0 belong to one shared dispatch family whose callers can be traced to vptr installer bodies, or do their callers come from unrelated code with no vptr store linkage. H1: exact decoded caller chains from the two wrappers reach ret-bounded bodies that install one of the three shared vtables, with byte anchors at the store sites. H2: callers are disjoint from vptr installer bodies and use no shared table literal. The distinguishing observation is an exact decoded E8 and E9 reverse-edge census from the two wrappers, then a second-level exact decoded reverse-edge census from each direct caller, cross-checked against raw PE dword hits for the three vtable addresses.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r297ak/cardB/evidence.py that performs one streaming TSV pass plus bounded PE seeks and emits all evidence in one file _r297ak/cardB/result.txt. In that one run collect:
1. Decode every E8 and E9 row in the TSV by instruction address plus sign-extended rel32 and image address width 6. Print exact decoded in-edges to 0x723ea0 and 0x723eb0 with caller address, bytes, mnemonic and operands. Count them. Include fake targets 0x723ea1 and 0x723eb1 as controls and require zero.
2. For each direct caller found in item 1 compute its ret-bounded body from the TSV address order. Print body start, body end, row count, caller site, and any immediate dword stores to vtable literals 0x7e195c, 0x7edfac or 0x7f108c inside that body. Print PE byte anchors at each store site and at each vptr store destination instruction.
3. For each distinct caller body start compute exact decoded E8 and E9 in-edges across the whole TSV. Print second-level caller addresses and their own ret-bounded body starts. Mark which second-level bodies contain any of the three vtable literals or vptr-like literals from 0x7e0000 to 0x810000.
4. For the three table addresses 0x7e195c, 0x7edfac and 0x7f108c print all whole-file raw little-endian dword hits, mapped to section and image VA, with eight surrounding bytes. Print TSV operand token rows for each table address and compare counts with raw dword hits in executable sections. Do not infer runtime table selection.
5. Controls: positive decode control bytes e8f1600000 at 0x40100a must decode to call 0x407100; negative PE control byte at 0x6d024e must be 0x8b not c3; fake store offset 0x2e row count must differ from real 0x2d row count. Print both source sha256, result row count, CR count and backtick count for result text.

Verdict discipline: choose H1 or H2 only from emitted output. Final files: _r297ak/cardB/evidence.py, _r297ak/cardB/result.txt, _r297ak/cardB/SUMMARY_B.md with verdict, exact counts, byte anchors, controls, hashes and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
