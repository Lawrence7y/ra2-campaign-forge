R297FN Card B - inspect the five global write sites in the 0x7c970c helper chain

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as the reproducible result exists. Do not launch gamemd.exe. Do not disassemble the whole .text with detail enabled. Use only the prepared corpus, symbols.json and bounded small-window PE byte reads.

Question: R300 showed that globals 0xb78bc0 and 0xb78bbc are referenced only in the 0x7c970c and 0x7cbec1 helper family. The five write sites 0x7c9761, 0x7c976c, 0x7c9778, 0x7c97a9 and 0x7c97c5 sit in the same strict body. Do these five writes form a reusable heap cursor, or are they generic argument spills for a chain of runtime helpers.

Hypotheses:
H1: The sites form a reusable heap cursor, because the strict body around them contains allocator API calls, vtable literal stores, 0x5518 field writes, multiple callers outside the helper family, or a self-referential loop that advances a global descriptor chain.
H2: The sites are generic runtime state in the helper family: the strict body has zero allocator calls, zero vtable literal stores, zero 0x5518 writes, and all incoming edges to the body come from within the 0x7c970c and 0x7cbec1 family; the globals are only a pair of scratch or cursor cells consumed by that family.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
Expected sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e and 1392706 rows.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
Expected sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000.
Symbols:
/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json

Method and once-only evidence command:
Write one Python script at /home/t628/projects/ra2-campaign-forge/_r297fn/cardB/evidence.py that streams insn.tsv once, loads symbols.json once, reads PE bytes with small bounded seeks via the section table, and emits all output in one command to /home/t628/projects/ra2-campaign-forge/_r297fn/cardB/result.txt. In that one script: (1) verify input hashes and TSV row count; (2) emit a raw 64-byte PE anchor at each of the five write sites and a decoded table from 0x7c970c through the first ret, labeling each row with address, bytes, mnemonic and operands; (3) within that strict body emit counts of allocator-style calls, vtable literal stores, 0x5518 writes, sub esp patterns, and all global writes with destination and source register; (4) scan the whole TSV once and emit all exact decoded E8 in-edges into 0x7c970c, with all source addresses, plus the count of any source outside the known helper family set 0x7c970c, 0x7cbec1, 0x7cbeca, 0x7d107d, 0x7d0f45, 0x7cf6b1 and 0x7cf77f; (5) emit every corpus row whose operand references 0xb78bc0 or 0xb78bbc, with address, bytes, mnemonic and operands, and group them by ret-bounded first-real-instruction body using 0x7c970c and 0x7cbec1 anchors; (6) check symbols.json for any record whose vtable_va, COL or type descriptor equals 0xb78bc0 or 0xb78bbc, report none or the record; (7) positive controls that the five write sites exist in the TSV and that the known edge 0x7c978e to 0x7c970c is decoded, negative control that fake globals 0xb78bc1 and 0xb78bbd have zero exact operand references; (8) hash all emitted lines and print the result sha256. All numbers from emitted data only.

Verdict discipline:
Choose H1 or H2. State the exact distinguishing observation with address and byte sequence. If the body cannot be resolved because the TSV lacks rows, say so explicitly and list the missing evidence. Do not infer runtime values or dynamic dispatch. No guessed numbers.

Final files:
_r297fn/cardB/evidence.py
_r297fn/cardB/result.txt
_r297fn/cardB/SUMMARY_B.md with verdict, write-site table, body pattern counts, in-edge census, global references, control results, hashes and requested versus actual turn count if available.
All files must be LF only, zero CR bytes and zero backtick characters.
