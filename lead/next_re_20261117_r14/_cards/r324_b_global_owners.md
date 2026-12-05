# R324 Card B - exact global-reference owners for the 12-byte record facility

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as reproducible evidence exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Use bounded TSV streaming and bounded PE reads only.

Question: which strict ret-bounded owner bodies read or write globals 0x87cb98, 0x87cb9c, 0x87cba0 and 0x87cba4, and is there a decoded store that writes the count at 0x87cba4 or establishes the base pointer loaded from 0x87cb98 or 0x87cb9c? The distinguishing observation is the exact decoded operand classification of every reference to those four addresses, attributed to the nearest preceding ret and nearest following ret in the monotonic decoded corpus.

Hypotheses:
H1: exactly one strict ret-bounded owner writes the count at 0x87cba4, and a small set of owners establishes the base pointer from 0x87cb98 or 0x87cb9c.
H2: no strict owner writes the count, or multiple distinct owners write it, so the facility has no unique counted owner.
H3: references exist only as address literals or indirect operands and cannot be attributed to a strict body by decoded rows.

Corpus, stream once and never load the whole file:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.
Prior evidence: strict consumer bodies 0x7d482c, 0x7d4975 and 0x7d58f0 contain three exact global refs at 0x7d4992 push [0x87cba0], 0x7d49b9 push [0x87cba0] and 0x7d49e6 mov ecx,[0x87cba4]; the PE anchor at file offset 0x47cb90 begins 00000008 00000000 00000003 00000007 00000078 0000000a. Raw dword values must be remeasured by this card.

Method and once-only evidence command: write ONE Python script at /home/t628/projects/ra2-campaign-forge/_r324/b/evidence.py that streams the TSV once, collects only rows whose operands contain exact address tokens for the four targets, attributes each to a strict ret-bounded owner, and emits ALL output once to /home/t628/projects/ra2-campaign-forge/_r324/b/result.txt. Do not make separate probe commands. Collect:
1. For each of the four exact addresses, print total reference rows, distinct owner count, reads, writes and address-only appearances. Classify a row as a write only when the decoded destination is the exact global address; classify a row as a read when the exact global address is a source or push operand; classify other exact token appearances as address-only. Print every reference row with address, bytes, mnemonic, operands, owner start, owner end, owner row count and its class.
2. Owner attribution must use the nearest preceding decoded ret row and nearest following decoded ret row in address order, with the owner start set to the instruction after the preceding ret. Print this rule and state the caveat that it is a decoded-address window, not proof of a real compiler function boundary.
3. Print the three rows immediately before and after each reference to the four globals, so store immediates and base-register establishment are visible. Identify explicitly any row that writes an immediate or register into 0x87cba4 and any row that loads 0x87cb98 or 0x87cb9c into a register later used as a base within the same owner.
4. PE anchors: print the 64-byte raw anchor and file offset at 0x87cb90, plus the four raw little-endian dwords at 0x87cb98, 0x87cb9c, 0x87cba0 and 0x87cba4 with their file offsets.
5. Positive controls: exact rows for 0x7d4992, 0x7d49b9 and 0x7d49e6 must appear with the expected operands if the prior evidence is correct. Negative controls: fake addresses 0x87cb99, 0x87cb9d, 0x87cba1, 0x87cba3 and 0x87cba5 must yield zero exact decoded rows.
6. Controls: corpus sha256, row count 1392706, PE sha256, zero CR and zero backtick bytes in all output files. Report positive and negative controls explicitly.

Verdict discipline: choose H1, H2 or H3 only from emitted output. Strict-owner attribution is a decoded-address-window statement, not a runtime claim. Final files: _r324/b/evidence.py, _r324/b/result.txt, _r324/b/SUMMARY_B.md with verdict, exact counts, all owner attributions, PE anchors, controls, hashes and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
