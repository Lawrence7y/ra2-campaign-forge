# R307A Card A - C7 writer census and vtable destination families

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as a reproducible result exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Use the provided decoded TSV, bounded PE byte seeks and symbols.json only.

Question: R301 reported three incompatible counts of C7 dword-immediate-to-absolute-memory writers (lead 542 decoded in VA 0x800000..0x900000, auditor 502 strict-section, raw 503). Is this a definition artifact, and do the writers cluster into vtable-like destination families with strict-body installation protocol? Distinguishing observation: a single reproducible census with explicit inclusion predicates, per-family destination histograms and immediate-value histograms, plus PE anchors and strict-body context for the largest families.

Hypotheses:
H1: the count spread is explained by different predicates (all decoded rows, section-valid destinations, raw byte-pattern rows), and at least one destination family consists of repeated aligned dword writes of pointer-range immediates inside short bodies that also reference a synchronization global.
H2: the count spread cannot be fully reconciled by predicates, or no destination family shows such installation protocol; only the zero-hit negative claim on 0x87bf50..0x87c1d0 survives.

Corpus:
_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e has 1392706 rows with columns addr, bytes, mnemonic, operands.
PE:
ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000.
Symbols:
out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r307a/cardA/evidence.py that performs one streaming TSV pass plus bounded PE and symbols reads, emitting all evidence in one file /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r307a/cardA/result.txt. In that one run collect:
1. One streaming pass over TSV selecting rows whose mnemonic is C7 or mov and whose operands encode a dword-immediate write to an absolute memory destination. Define and print three predicates: P1 decoded destination in 0x800000..0x900000, P2 same plus destinationVA minus image base inside a valid PE section raw span, P3 raw byte pattern c7 05 in the PE over all sections. Print the exact counts for P1 P2 P3 and derive how the three reported numbers map to these predicates; do not assert an unexplained count.
2. For P1 emit a destination histogram grouped by aligned 0x100 block and an immediate histogram grouped by 0x10000 block, each with top 20 groups and exact counts. List every destination that occurs at least 4 times with its immediate values and source addresses.
3. For the top 5 destination families from item 2, decode each from the nearest preceding ret boundary in TSV through the first following ret, capped at 256 instructions; print every instruction row, total body length, and whether operand token 87c2a8 occurs in that body. Do not claim a class identity that symbols.json does not support.
4. PE anchors: read 32 bytes at file offset for each top-5 destination and for the top-5 source addresses; print hex and assert VA minus 0x400000 mapping. Check symbols.json for any class vfunc whose address equals any top-5 destination and print matches, or zero matches.
5. Controls: positive control that known store a3c48bb700 at 0x7cb365 decodes at the expected TSV row; negative control fake destination b78bc5 must have zero P1 rows; negative control fake byte pattern c7 06 count printed as zero or actual. Print PE hash, TSV hash, symbols hash, corpus row count, result CR count and result backtick count.

Positive controls: known store row exists, PE anchor reads return 32 bytes, symbols.json parses. Negative controls: fake destination zero, result has zero CR and zero backticks. Verdict discipline: choose H1 or H2 only from emitted output. No runtime claim, no object identity beyond symbols.json. Final files: lead/next_re_20261117_r14/_r307a/cardA/evidence.py, result.txt, SUMMARY_A.md with verdict, exact counts, PE anchors, controls, hashes and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
