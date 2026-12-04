# R307A Card B - external readers of the 0xb78bc4 object-address table

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as a reproducible result exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Use decoded TSV, bounded PE byte seeks and symbols.json only.

Question: R301 established that 0xb78bc4 is a mutable pointer to an 80-byte table of 20 object addresses at 0x87bf50..0x87c1b0, written at 0x7cb365 and 0x7cb37e. R300Q found 19 decoded references to 0xb78bc4. Which references are actual external readers of the table, and do the specific sites 0x7d2dc3, 0x7d2e42, 0x7d3419 and 0x7d57d8 consume the 20-entry object table or a different structure? Distinguishing observation: per-site decoded strict-body instruction sequences showing the load of 0xb78bc4 followed by scaled indexing, bounds constants and the field offsets used, plus PE byte anchors.

Hypotheses:
H1: the four named sites load 0xb78bc4 and then use stride-0x20 indexing within a bound consistent with 20 entries, proving they read the object-address table.
H2: one or more named sites do not load 0xb78bc4, use a different base or stride, or use a bound inconsistent with 20 entries; classify each site separately and do not generalize.

Corpus:
_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows, columns addr, bytes, mnemonic, operands.
PE:
ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000.
Symbols:
out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r307a/cardB/evidence.py that performs one streaming TSV pass plus bounded PE and symbols reads, emitting all evidence in one file /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r307a/cardB/result.txt. In that one run collect:
1. All decoded TSV rows with exact operand token b78bc4 or rewritten variants used by TSV, listing address, bytes, mnemonic and operands; count reads versus writes by mnemonic and operand role.
2. For each of the four named sites, decode a strict body from the nearest preceding ret boundary through the first following ret, capped at 256 instructions, printing every row. Mark whether the global 0xb78bc4 is loaded in that body, the register holding it, every indexed memory read through that register, the scale and displacement constants, and any compare or bound constant near the indexing.
3. For each indexed read found in item 2, print whether the stride is 0x20 or another value, whether the displacement is within 0x00..0x60 of an object slot, and whether the bound constant is consistent with 20 entries. Classify each named site H1 or H2 with explicit reasons.
4. PE anchors: read 32 bytes at file offset for each named site and for each distinct indexed-read site; print hex and assert VA minus 0x400000 mapping. Check symbols.json for any class vfunc whose address equals any named site and print matches, or zero matches.
5. Controls: positive control that the known store a3c48bb700 at 0x7cb365 appears in the token census; negative control fake token b78bc5 must have zero hits; fake site 0x7d2dc4 must have no body load of 0xb78bc4. Print PE hash, TSV hash, symbols hash, corpus row count, result CR count and result backtick count.

Positive controls: known store row exists, PE anchor reads return 32 bytes, symbols.json parses. Negative controls: fake token zero, fake site test as specified, result has zero CR and zero backticks. Verdict discipline: choose H1 or H2 per site only from emitted output. No runtime values, no object identity beyond symbols.json. Final files: lead/next_re_20261117_r14/_r307a/cardB/evidence.py, result.txt, SUMMARY_B.md with verdicts, exact counts, PE anchors, controls, hashes and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
