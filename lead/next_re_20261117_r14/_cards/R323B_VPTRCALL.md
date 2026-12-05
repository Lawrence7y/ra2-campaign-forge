# R323 Card B - vptr array consumption in the random-map cache routine

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as a reproducible result exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Use bounded PE byte reads, the decoded TSV and symbols.json only.

Game code question: routine 0x595ce0 stores derived vptr 0x7ed94c and calls 0x7c8e17 three times with push 0x140. Its sole direct caller is inside the 0x596274 random-map cache body. Where is that vptr array consumed, and do the 0x140 allocations hold WIN32_FIND_DATAA pointers or separate descriptor records?

Distinguishing observation: if H1, the caller chain contains direct or indirect calls that load vptr-derived function pointers from objects whose vptr is 0x7ed94c, and the 0x140-byte buffers are written with WIN32_FIND_DATAA-sized records or pointers to them in the same ret-bounded bodies. If H2, no such vptr-derived call or record write exists; the vptr array may be initialized but not consumed in this static chain, and the allocation role remains unproven.

Hypotheses:
H1: static evidence shows a vptr-derived indirect call in the caller chain and a concrete write pattern tying the 0x140 buffers to WIN32_FIND_DATAA data or pointers.
H2: static evidence shows initialization only, with no qualifying vptr consumption or no qualifying write pattern.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.
Symbols:
/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r323/cardB/evidence.py that performs a single streaming TSV pass plus bounded PE and symbols reads, emitting all evidence in one file /home/t628/projects/ra2-campaign-forge/_r323/cardB/result.txt. In that one run collect:
1. exact operand-token census for 0x7ed94c and 0x7ed92c, every hit address with bytes, mnemonic and operands; list raw-rel32 E8 and E9 in-edges for 0x595ce0 and 0x596274 with source addresses and counts.
2. strict ret-delimited body containing 0x596274 from 0x595fb0 through its first c3 ret, cap at 256 decoded rows per segment; print all rows in segments around every call to 0x595ce0, every indirect call through a register or memory slot, and every reference to 0x82bb0c, 0x829abc or 0x82bb24.
3. for each indirect call in the 0x596274 body, print the call address, called register or memory slot, all prior writes to that register or slot in the same body, and whether any prior instruction loads a dword from an address whose operand includes an object pointer with known derivation from 0x595ce0. Treat only a vptr-indexed call as H1 vptr consumption.
4. for the three push 0x140 sites in 0x595ce0, list each site address, the immediately following call and the 40 instructions after it; enumerate every immediate displacement used for writes into the returned pointer, every call that receives the returned pointer, and every size constant associated with WIN32_FIND_DATAA. State whether each allocation is a pointer array, a WIN32_FIND_DATAA record buffer, or undetermined from the bytes.
5. symbols.json lookup for 0x007ED94C and 0x007ED92C, including class names and all vfunc addresses; bounded PE reads of 32 bytes at the file offsets for 0x595ce0, 0x596274, the three push sites and the three string addresses; print hex and assert VA minus 0x400000 mapping. Resolve IAT addresses for FindFirstFileA, CreateDirectoryA and CopyFileA from the PE import table and print their addresses.
6. controls: known real edge 0x596274 to 0x595ce0 must be present; fake targets 0x595ce1 and 0x7ed94d must have zero exact E8 in-edges or zero exact operand-token hits as appropriate; print PE hash, TSV hash, symbols hash, corpus row count, result CR count and result backtick count.

Positive controls: helper entries decode in TSV, PE anchors return 32 bytes, symbols.json parses, known edge exists, imports resolve. Negative controls: fake addresses are zero, result has zero CR and zero backticks. Verdict discipline: choose H1 or H2 only from emitted output. No runtime claim, no filename existence claim, no callback identity beyond static evidence. Final files: _r323/cardB/evidence.py, _r323/cardB/result.txt, _r323/cardB/SUMMARY_B.md with verdict, exact counts, anchors, controls, hashes and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
