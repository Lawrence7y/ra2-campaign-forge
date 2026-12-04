R297FN Card A - classify the local helper at 0x7cf7bd and the 0x7cf7e8 branch

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as the reproducible result exists. Do not launch gamemd.exe. Do not disassemble the whole .text with detail enabled. Use only the prepared corpus, symbols.json and bounded small-window PE byte reads.

Question: In R300 the write site 0x7cf7ac was classified as table-lifecycle cursor init, and the body 0x7cf7bd was seen reading 0xb78b94 and 0xb78b98. Is 0x7cf7bd a local allocator helper that decides existence or capacity of a 0x14-byte descriptor table, or is it only a passive offset calculator with no relation to allocation state, and is the sibling body 0x7cf7e8 the actual allocator helper reached by the other branch.

Hypotheses:
H1: 0x7cf7bd contains allocator API calls, vtable literal writes, writes at offset 0x5518, or writes to global table cursors 0xb78b8c, 0xb78b90, 0xb78b94 and 0xb78b98, so it participates in construction or allocation.
H2: 0x7cf7bd is a bounded read-only capacity or existence test whose strict body has no allocator call, no vtable literal write, no 0x5518 write and no global cursor writes; its only writes are to local registers before a conditional return, so it is a consumer of table state and not a construction path.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
Expected sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e and 1392706 rows. Header is address, bytes, mnemonic, operands separated by tab. No column header.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
Expected sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000.
Symbols:
/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json

Method and once-only evidence command:
Write one Python script at /home/t628/projects/ra2-campaign-forge/_r297fn/cardA/evidence.py that streams insn.tsv once, loads symbols.json once, reads PE bytes with small bounded seeks via the section table, and emits all output in one command to /home/t628/projects/ra2-campaign-forge/_r297fn/cardA/result.txt. In that one script: (1) verify input hashes and TSV row count; (2) emit raw PE bytes for a 64 byte window at 0x7cf7bd and print a table of decoded instructions from 0x7cf7bd through the ret at 0x7cf7e7, labeling each with address, bytes, mnemonic and operands; (3) emit counts of all global writes, all immediate stores of vtable literals 0x7e195c, 0x7edfac and 0x7f108c, all writes with operand 0x5518, all calls and their resolved E8 destinations, and all sub esp or stack allocation patterns inside that strict body; (4) scan the whole TSV once and list all exact decoded E8 in-edges into 0x7cf7bd, with source addresses, bytes and mnemonics; (5) for the three source bodies at 0x7c93f9, 0x7d0f88 and 0x7d108a emit their 32-byte PE anchors and the 20 preceding and 20 following corpus rows around each source, with ret-bounded body starts and ends under first-real-instruction convention; also emit the strict body table from 0x7cf7e8 through its first ret with the same allocator, vtable, 0x5518 and global-write pattern counts and all exact decoded E8 in-edges into 0x7cf7e8; (6) emit explicit positive controls that 0x7cf7bd reads 0xb78b94 and 0xb78b98, and negative controls that fake address 0x7cf7be has zero exact decoded E8 in-edges and that the strict body contains zero vtable immediate stores; (7) hash all emitted lines and print the result sha256. Never estimate. All numbers from emitted data only.

Verdict discipline:
Choose H1 or H2 for 0x7cf7bd and separately classify the 0x7cf7e8 body as allocator helper or non-allocator consumer. State the exact distinguishing observation with address and byte sequence. If the TSV lacks rows at a target, say so explicitly and list the missing evidence. Do not infer runtime values, dynamic dispatch or ownership. No guessed numbers.

Final files:
_r297fn/cardA/evidence.py
_r297fn/cardA/result.txt
_r297fn/cardA/SUMMARY_A.md with verdict, body table, pattern counts, in-edges, source body controls, PE anchors, hashes and requested versus actual turn count if available.
All files must be LF only, zero CR bytes and zero backtick characters.
