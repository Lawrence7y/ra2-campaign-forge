# R311 Card A Executor: eighteen callers of 0x7d140b

Role: executor, family hy4, model work/cn:hy4flash-free. Static only, no game launch. Requested 80 turns, deliver as soon as reproducible.

Question Q1: do the 18 direct callers of 0x7d140b represent a single family that reaches the 0x87c7a8 sentinel lifecycle, or do they split into distinguishable static families by their enclosing strict function bodies? Distinguishing observation: the complete 18-row direct-call xref list, each caller enclosing function start, and whether each strict body references 0x87c7a8, calls 0x7d1386 or 0x7d13da, or writes field +0x50 with 0x87cb20.

One-command evidence discipline: write one Python script _r311/cardA/evidence.py and run it once to emit _r311/cardA/result.txt and _r311/cardA/SUMMARY_A.md in a single invocation. Stream _r281_lead/insn.tsv once, never load whole-text md.detail, and use pefile for bounded PE reads.

Verify sha256 of _r281_lead/insn.tsv, ra2bench/gamemd.exe and out/reverse/symbols.json against 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 and 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688. Count TSV rows.

Published predicates: a direct call xref is a row with mnemonic call and operand exactly 0x7d140b; a strict function body is rows from a function start through its first ret; an enclosing function start is the nearest earlier row with mnemonic ret plus one, or the section start if no such row exists. Report the complete xref list with row address, bytes and enclosing function start. For each enclosing function strict body, report counts of rows referencing 0x87c7a8, direct calls to 0x7d1386 and 0x7d13da, writes to field +0x50, and writes of 0x87cb20. Classify a caller as lifecycle-linked if its strict body has any such sentinel, lifecycle call or +0x50 second-table reference; otherwise class it as other. Report the four previously disputed xrefs 0x7c9cce, 0x7cb49d, 0x7cb4aa and 0x7cb915 explicitly with their enclosing function starts.

Controls: positive control requires exactly 18 direct call xrefs to 0x7d140b and inclusion of those four rows. Positive control PE bytes at 0x7c9cce, 0x7cb49d, 0x7cb4aa and 0x7cb915 must match TSV bytes at computed file offsets. Negative control fake target 0x7d140c must have zero direct call xrefs. State all controls as PASS or FAIL.

Verdict format: H1 means one static family with strict-body lifecycle evidence; H2 means multiple static families or no such evidence. Include VERDICT, counts, complete xref table, per-family body statistics, PE anchors, controls and hash checks. All deliverables LF only with zero CR and zero backticks. Do not modify four-piece files, gates or FACT_INDEX.
