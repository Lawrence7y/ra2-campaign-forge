# R297AS Card A - decode helper target 0x7c970c and classify its family

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as a reproducible result is obtained. Do not launch gamemd.exe. Do not disassemble the whole .text with detail enabled. Use only the prepared corpus, symbols.json and bounded small-window PE byte reads.

Question: R297AR showed that callee 0x7c978a has a strict body of eight instructions at 0x7c978a..0x7c979b with one outgoing direct edge from 0x7c978e to 0x7c970c. Is 0x7c970c itself an object construction root or a vtable writer, or is it another generic runtime helper that is part of the same non-construction family.

Hypotheses:
H1: 0x7c970c contains immediate stores of vtable literals 0x7e195c, 0x7edfac or 0x7f108c, or writes at offset 0x5518, or allocator calls, so it is construction related and the 0x7c978a to 0x7c970c edge leads into construction.
H2: 0x7c970c has zero vtable literal stores, zero offset 0x5518 writes, zero allocator calls and hundreds of decoded E8 in-edges, so it is another generic runtime helper and the edge stays inside the helper family.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
Expected sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e and 1392706 rows. Header is address, bytes, mnemonic, operands separated by tab. No column header.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
Expected sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000.
Symbols:
/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json

Method and once-only evidence command:
Write one Python script at /home/t628/projects/ra2-campaign-forge/_r297as/cardA/evidence.py that streams insn.tsv once, loads symbols.json once, reads PE bytes with small bounded seeks via the section table, and emits all output in one command to /home/t628/projects/ra2-campaign-forge/_r297as/cardA/result.txt. In that one script: (1) verify input hashes and TSV row count; (2) emit raw PE bytes for a 64 byte window at 0x7c970c and print a table of decoded instructions starting at 0x7c970c until the first ret, labeling each with address, bytes, mnemonic and operands; (3) emit all direct outgoing edges decoded from that strict body, resolving each E8 and E9 rel32 destination; (4) scan the whole TSV once and count exact decoded E8 in-edges into 0x7c970c, emit the first 12 source addresses in sorted order and the total; (5) within the strict body emit counts of immediate stores of each of the three vtable literals, any write whose operands include 0x5518, any sub esp or push size or call to an allocator style target, and any store of a 0x7eXXXX or 0x7fXXXX immediate; (6) check symbols.json for any class record whose vtable_va, COL or type descriptor equals 0x7c970c or 0x7c978a and report none or the record; (7) emit positive and negative controls including a fake address 0x7c970d with zero exact in-edges, and a sha256 over all emitted lines. Print all numbers from actual data only. Never estimate.

Controls:
Positive controls: PE sha256, TSV sha256 and TSV row count match expected; the byte at 0x7c978e decodes as a call or jump whose rel32 resolves to 0x7c970c; the strict body 0x7c970c window maps to a PE raw-backed section. Negative control: fake address 0x7c970d has zero exact decoded E8 in-edges.

Verdict discipline:
Choose H1 or H2. State the exact distinguishing observation with address and byte sequence. If the body cannot be resolved because the TSV lacks rows at that address, say so explicitly and list the missing evidence. Do not infer runtime values or dynamic dispatch. No guessed numbers. All numbers must come from the emitted output.

Final files:
_r297as/cardA/evidence.py
_r297as/cardA/result.txt
_r297as/cardA/SUMMARY_A.md with verdict, body table, outgoing edges, in-edge count and first sources, pattern counts, controls, PE and TSV sha256, result sha256, and requested versus actual turn count if available.
All files must be LF only, zero CR bytes and zero backtick characters.
