# R324 Card A - conditional esi and ecx definitions in the tail fragment

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as reproducible evidence exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Use bounded TSV streaming and bounded PE reads only.

Question: inside the ret-bounded fragment 0x66d527..0x671e8b, can any conditional definition of esi or ecx after 0x66d547 reach the tail accesses 0x66fe06, 0x66fe0c and 0x66fe26 without crossing the writer block containing 0x66d547, when every call or indirect branch is treated as a may-clobber boundary for both registers? The distinguishing observation is the set of definition blocks that still reach each tail block after the writer block is removed, plus the number of call or indirect sites on those paths.

Hypotheses:
H1: no such definition or may-clobber path exists; every path from fragment entry to every tail access crosses the 0x66d547 writer block.
H2: at least one conditional definition or may-clobber path reaches a tail access while bypassing the writer block.
H3: decoded rows are insufficient because indirect branches or unresolved fallthrough make the bypass decision ambiguous.

Corpus, stream once and never load the whole file:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.
Prior evidence: the fragment has 5069 decoded rows inclusive 0x66d527..0x671e8b; the three esi writes are 0x66d547 mov esi,ecx, 0x671e41 add esi,0x1800 and 0x671e86 pop esi; lead rule-D found a 319-block, 538-edge fully reachable ret fragment in which the writer block dominates all three tail blocks. This card tests the narrower conditional-definition and may-clobber question, not a dynamic execution-order claim.

Method and once-only evidence command: write ONE Python script at /home/t628/projects/ra2-campaign-forge/_r324/a/evidence.py that streams the TSV once into a bounded list of fragment rows, builds the decoded CFG, and emits ALL output once to /home/t628/projects/ra2-campaign-forge/_r324/a/result.txt. Do not make separate probe commands. Collect:
1. Exact body boundary rows, total decoded row count, row indices of 0x66d547, 0x66fe06, 0x66fe0c and 0x66fe26, and the exact decoded row for each of those four addresses.
2. Every row in the fragment whose mnemonic writes esi or ecx, with address, bytes, mnemonic, operands, row index, block index and incoming-edge list. Mark each as conditional if its block has more than one incoming edge or is reached by a jcc fallthrough edge. State total write counts for esi and ecx.
3. Print all direct calls, all register-indirect call or jmp rows and all direct jmp targets inside the fragment. State whether any indirect row is unresolved. For the may-clobber test, treat every call or indirect branch encountered on a path as a boundary that invalidates any prior esi or ecx definition.
4. Build a baseline CFG and a writer-removed CFG using leaders at body entry, branch targets and instructions after jcc, jmp, call and ret, with edges for jcc target plus fallthrough, jmp target only, ret to exit, call to fallthrough, and normal fallthrough otherwise. Print block count, edge count, reachable block count from the first non-ret body row, and for each tail block print its incoming edges, dominator set size, whether the writer block is in the dominator set, whether the tail is reachable from each conditional definition block after writer removal, and the count of call or indirect sites on those paths.
5. PE anchors: print 64-byte raw anchors and file offsets for 0x66d547, 0x66fe06, 0x66fe0c, 0x66fe26 and for every conditional definition found in step 2.
6. Positive controls: exact rows for 0x66d547 bytes 8bf1, 0x66fe06 bytes 8b8eec130000 and 0x66fe26 bytes dd9ee8130000 must appear. Negative controls: fake addresses 0x66d548, 0x66fe07, 0x66fe27 must yield zero exact decoded rows.
7. Controls: corpus sha256, row count 1392706, PE sha256, zero CR and zero backtick bytes in all output files. Report positive and negative controls explicitly.

Verdict discipline: choose H1, H2 or H3 only from emitted output. Dominance and reachability are static decoded-CFG statements, not runtime claims. Final files: _r324/a/evidence.py, _r324/a/result.txt, _r324/a/SUMMARY_A.md with verdict, exact counts, CFG statistics, PE anchors, controls, hashes and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
