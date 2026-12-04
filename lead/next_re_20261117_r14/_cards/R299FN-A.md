R299 Card A - resolve helper bodies and in-edge callers near the reverse cursor walker

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as a reproducible result exists. Do not launch gamemd.exe. Do not disassemble the whole .text with detail enabled. Use only the prepared corpus, symbols.json and bounded small-window PE byte reads.

Question: In R298 the body at 0x7cbe1c reverse-walks a function-pointer range held by globals 0xb78bc0 and 0xb78bbc, and calls small helpers 0x7cbec1, 0x7cbeca and 0x7cbed3. What are the strict bodies of those three helpers, and do they read or write the cursor pair, call the 0x7c970c family, or show allocator, rep movs, vtable or 0x5518 signatures. Which function contains the four exact E8 call sites 0x7cbde4, 0x7cbdf5, 0x7cbe04 and 0x7cbe13, and does it look like a registrant of the function-pointer range rather than a dispatcher.

Hypotheses:
H1: the helpers are cursor-family internals with cursor reads or writes, rep movs or allocator structure, and the four call sites belong to one registration function that stores pointers into the range.
H2: the helpers are generic small dispatch or validation routines with zero cursor access and zero copy or allocator signatures, and the four call sites are thin argument-forwarding wrappers that do not store pointers into the range.
H3: the helpers are vtable or object construction utilities with vtable literal stores, 0x5518 writes or indirect import calls to allocator functions.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
Expected sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e and 1392706 rows. Each row is address, bytes, mnemonic, operands separated by tabs. No column header.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
Expected sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000.
Symbols:
/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json

Method and once-only evidence command:
Write one Python script under /home/t628/projects/ra2-campaign-forge/_r299/cardA/ that streams insn.tsv once, loads symbols once, reads PE bytes with small bounded seeks via the section table, and emits all output in one command to result.txt. In that one script: (1) verify input hashes and row count; (2) emit ret-bounded strict body tables under first-real-instruction convention at 0x7cbec1, 0x7cbeca, 0x7cbed3, 0x7cbde4 and 0x7cbdf5 with start address, end address, row count, byte count, and each address, bytes, mnemonic and operands; (3) for each strict body emit counts and addresses of references to 0xb78bc0 and 0xb78bbc with read or write classification, all E8 direct calls decoded as little-endian signed rel32, all indirect call slots, all rep movsd or rep movsb, all vtable literal immediate stores of 0x7e195c, 0x7edfac and 0x7f108c, all 0x5518 operand writes, all sub esp patterns, and all stores through absolute addresses; (4) emit the exact E8 in-edge census into each of 0x7cbec1, 0x7cbeca and 0x7cbed3 over the whole corpus, with fake targets 0x7cbec2, 0x7cbecb and 0x7cbed4 as negative controls; (5) emit a 32 byte PE anchor at each strict body start, at each first ret, and at every exact E8 in-edge source; (6) identify the earliest preceding ret boundary before 0x7cbde4 and the earliest following ret boundary after 0x7cbe13 in the corpus, emit that row span as the containing function, and count in it all store instructions whose operands name immediate absolute addresses, pushes of immediates and E8 calls; (7) emit positive controls that the corpus rows at 0x7cbec1, 0x7cbeca, 0x7cbed3, 0x7cbde4 and 0x7cbdf5 exist and that the E8 at 0x7cbde4 decodes to 0x7cbe1c; emit negative controls that fake targets have zero decoded E8 in-edges and that fake globals 0xb78bc1 and 0xb78bbd have zero operand references; (8) hash all emitted lines and print result sha256. Never estimate. All numbers from emitted data only.

Verdict discipline:
Choose H1, H2 or H3. State the exact distinguishing observation with address and byte sequence. If the corpus lacks rows at a target, say so explicitly and list the missing evidence. Do not infer runtime values, dynamic dispatch or ownership. No guessed numbers.

Final files under _r299/cardA/: evidence.py, result.txt and SUMMARY_A.md with verdict, body tables, pattern counts, in-edges, containing function analysis, PE anchors, hashes and requested versus actual turn count if available. All files LF only, zero CR bytes and zero backtick characters.
