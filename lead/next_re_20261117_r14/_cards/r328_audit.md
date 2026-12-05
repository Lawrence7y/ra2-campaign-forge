# R328 Audit card for record base origin and count consumers

Task ID: r328_audit
Role: auditor
Provider: magpie-anthropic
Model: work/cn:hy4flash-free
Requested framework turns: 80

You are auditing two executor results. Do not trust their verdicts. Re-derive every claim from the raw corpus and PE with your own script in one command.

Raw corpus: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv, sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows. Binary: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe, sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.

Executor A result: /home/t628/projects/ra2-campaign-forge/_r328/a/SUMMARY_A.md and /home/t628/projects/ra2-campaign-forge/_r328/a/result.txt. Its lead question is whether the two loop families with write rows 0x7d4b2c, 0x7d4b46 and 0x7d5971 share the decoded origin 0x87cb98 and 0x87cb9c before the bounded record-array writes.

Executor B result: /home/t628/projects/ra2-campaign-forge/_r328/b/SUMMARY_B.md and /home/t628/projects/ra2-campaign-forge/_r328/b/result.txt. Its lead question is the first decoded use of the count value loaded at 0x7d48de, 0x7d4b96 and 0x7d5a32.

Audit point A1: independently verify the exact instruction rows and ret-bounded owner windows for all global-load pairs at 0x7d4b0f, 0x7d4b15, 0x7d4b31, 0x7d4b37, 0x7d5952, 0x7d5958, 0x7d5976 and 0x7d597c, with bytes and operands. State AGREE or DISAGREE with exact counts.

Audit point A2: independently recompute the reaching definitions for base and bound registers at 0x7d4b2c, 0x7d4b46 and 0x7d5971. Determine whether both loop families obtain their bounds from the same decoded 0x87cb98 and 0x87cb9c loads, and whether any call, ret, conditional branch or redefinition intervenes on the straight decoded sequence before the writes. Give a single clear verdict H1, H2 or H3 for the lead Q1.

Audit point B1: independently verify the three count-read rows and the exact decoded rows from each reader to the claimed first use, including 0x7d48ea, 0x7d48ed, 0x7d4ba9 and 0x7d5a44. Detect any ecx redefinition, ret, jcc, jmp or call before the claimed first use. Give a single clear verdict H1, H2 or H3 for the lead Q2.

Audit point B2: independently parse the PE section table and verify the VA-to-file mapping and raw bytes for 0x87cba4, 0x7d48de, 0x7d4b96 and 0x7d5a32. Verify positive and negative controls, corpus hash and row count. State AGREE or DISAGREE for each executor output.

Deliverable: /home/t628/projects/ra2-campaign-forge/_r328/audit/AUDIT.md. Use one self-contained deterministic script, bounded memory, LF-only output, zero backticks. The report must contain a per-point A1 A2 B1 B2 verdict line with exactly AGREE or DISAGREE relative to each executor, plus exact evidence rows and bytes, plus a final tally line AGREE count, DISAGREE count, UNSUPPORTED count. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Do not edit executor files, gate files, FACT_INDEX or four-piece files. Finish with one verification command checking file existence, sha256, line count, CR count and backtick count, then report task id, framework turns used and elapsed minutes.
