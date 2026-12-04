# R300FN Card B - callers of the four argument forwarding wrappers

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as a reproducible result exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Use bounded PE byte seeks and the decoded TSV only. All output files must be LF only, zero CR and zero backticks.

Question: who calls the four wrappers at 0x7cbddc, 0x7cbded, 0x7cbdfe and 0x7cbe0d, and do the two wrapper families with third push [esp+0xc] versus constant 0 feed the same array or two separate global ranges? Distinguishing observation: exact decoded E8 in-edges for each wrapper, the raw rel32 bytes at those call sites, the globals touched in each caller body, and whether the callers pass a pointer from the same source.

Hypotheses:
H1: all four wrappers have callers in one shared caller body and all feed the same 0xb78bc0 and 0xb78bbc array range.
H2: the wrappers have distinct caller bodies, or one family has zero in-edges, or the caller bodies reference different absolute global ranges, or the third argument source differs by caller.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.
Prior evidence is a clue only, not authority:
/home/t628/projects/ra2-campaign-forge/_r300_r3/EVIDENCE_R300_R3.md

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r300fn/cardB/evidence.py that performs one streaming TSV pass plus bounded PE reads, emitting all evidence in one file _r300fn/cardB/result.txt. In that one run collect:
1. exact decoded E8 in-edge census for each of the four wrapper entries: compute target as call address plus instruction length plus signed rel32 decoded from the raw bytes column, and list every call site address, raw bytes and containing body.
2. fake entry negative controls at 0x7cbddd, 0x7cbdee, 0x7cbdff and 0x7cbe0e must have zero exact E8 in-edges.
3. for each distinct caller body, find the nearest preceding ret and following ret to bound it, print body start, body end, row count, all rows that mention any absolute global address in operands, and all push or mov instructions within 12 rows before each call site.
4. classify the third argument at each call site by tracing the nearest push that feeds it, and print whether it is [esp+offset], an immediate, or a register; do not infer runtime values.
5. from raw PE bytes print 32-byte windows at each call site and at each wrapper entry, confirm section mapping by VA minus 0x400000, and assert each E8 rel32 recomputes to the claimed wrapper entry.
6. print PE hash, TSV hash, corpus row count, result CR count and result backtick count; assert CR and backtick counts are zero.

Output _r300fn/cardB/result.txt and _r300fn/cardB/SUMMARY_B.md with verdict H1 or H2, exact addresses, raw bytes, counts, hashes, controls, and requested versus actual turn count if available. Do not start gamemd, do not do whole-text detail disassembly, do not claim runtime behavior, and do not edit gate or FACT_INDEX files.
