R297AN AUDIT CARD: read-only cross-family audit of R297AN static evidence

You are an auditor. Do not modify cards, invariants, gates, prior round directories or executor outputs. Use read-only commands only. Requested budget: 50 turns. Produce one self-contained audit script and one output file.

Context: two executor cards are running against _r281_lead/insn.tsv and ra2bench/gamemd.exe. Card A tests whether decoded E8 caller bodies of the seven vtable slot zero writers contain vptr literal stores and form one construction family. Card B tests whether any exactly decoded rel32, rel8 or fall-through edge enters the dispatch bodies 0x6d1770 and 0x6d17b1 from another ret-bounded body. Executor outputs will be in _r297an/cardA/result.txt and _r297an/cardB/result.txt.

Use ONE self-contained Python 3 script and ONE command to output all audit evidence. The script must:
1. Verify sha256 of TSV 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e and PE 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, and TSV row count 1392706.
2. Stream the TSV once and independently compute all exact decoded E8/E9 source-to-target edges ending at 0x40d1b0, 0x40d290, 0x5bda40, 0x5bdf70, 0x5be9b0, 0x6cfe20, 0x692290, 0x6d1770 and 0x6d17b1. Print source, raw bytes, target and count per target.
3. Independently count exact operand-token occurrences of 0x7e195c, 0x7edfac, 0x7f108c, 0x6d1770, 0x6d17b1, fake 0x7e195d and fake 0x6d1771. Print hits with address, bytes, mnemonic, operands.
4. Use small PE reads to verify positive-control bytes at 0x6d177b a11cccb000, 0x6d17b8 8b0d1cccb000, 0x692293 e8 and 0x6cfe20 nearby; fake addresses need no PE read. Print exact byte sequences.
5. Read executor result.txt files when present. For each verdict line, restate it and compare with the independent edge and token census. Classify each comparison as PASS, FAIL or INF when executor output is missing. Do not trust executor counts without recomputation.
6. Write the audit output to _r297an/audit/audit_out.txt and print sha256 of that file at the end after writing it.

Deliverables under _r297an/audit/: audit_r297an.py, audit_out.txt. All files LF, no CR bytes, no backticks anywhere in card-facing files. Return a compact final verdict list; do not paste the whole output into your chat response.
