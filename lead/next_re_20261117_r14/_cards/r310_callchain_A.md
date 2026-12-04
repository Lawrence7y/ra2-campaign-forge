# R310 Card A Executor: lifecycle wrapper call chain

Role: executor, family hy4, model work/cn:hy4flash-free. Static only, no game launch. Requested 80 turns, deliver as soon as reproducible.

Question Q1: are 0x7cd960 and 0x7cd989 two phases of one lifecycle wrapper chain, or unrelated entry points? Distinguishing observation: global direct-call xrefs to each helper and to their enclosing wrappers, and the strict-body sentinel 0x87c7a8 sequence that joins them.

One-command evidence discipline: write one Python script _r310/cardA/evidence.py and run it once to emit _r310/cardA/result.txt and _r310/cardA/SUMMARY_A.md in a single invocation. Stream _r281_lead/insn.tsv once, never load md.detail over whole .text, and do bounded PE reads via pefile.

Verify sha256 of _r281_lead/insn.tsv, ra2bench/gamemd.exe and out/reverse/symbols.json against 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 and 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688. Count TSV rows.

Published predicates: direct call xref is a row with mnemonic call and operand exactly 0xADDR; strict function body is rows from the function start through its first ret; the lifecycle sentinel is dword 0x87c7a8. Report complete xref lists and counts for call targets 0x7cd960, 0x7cd989, 0x7d1386, 0x7d13da, 0x7d13f8 and 0x7d140b. Report strict bodies of 0x7d1386 and the small body starting 0x7d13da through its ret, including every call, every reference to 0x87c7a8, and every indirect call slot. Identify the unique call site of 0x7d1386 and name its enclosing function start.

Controls: positive control call e8073b0000 from 0x7cd87a must target 0x7d1386; positive control PE bytes at 0x7cd87a and 0x7d1386 must match TSV bytes. Negative control: a fake target 0x7d1387 must have zero direct call xrefs. State all controls as PASS or FAIL.

Verdict format: H1 means both helpers are phases of one chain with strict-body evidence; H2 means no such chain. Include VERDICT, counts, full xref lists, body rows, PE anchors, controls and hash checks. All deliverables LF only with zero CR and zero backticks. Do not modify four-piece files, gates or FACT_INDEX.
