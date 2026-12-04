# R307A Audit - independent check of writer census and table readers

You are a HY4 Flash Free auditor on t628. Requested budget: 80 turns. Do not trust executor summaries. Start from raw PE, decoded TSV and symbols.json only. Deliver once all checks are reproduced in one script run.

Claim set to refute or confirm:
C1: P1 decoded C7 immediate-to-absolute-destination writers in VA 0x800000..0x900000 are exactly one of 542 502 or 503 under stated predicates, and the historical 192 count is not reproduced by any reasonable predicate. Reproduce each predicate independently and print counts and first five rows per predicate.
C2: every destination family with at least 4 occurrences has zero immediate or destination in 0x87bf50..0x87c1d0, and operand token 87c2a8 occurs in at most a small number of strict bodies containing such writers. Independently list all such family destinations and the bodies containing 87c2a8.
C3: PE bytes at VA 0x7cb35f encode E8 with rel32 target 0x7d3374, at VA 0x7cb365 are a3c48bb700, at VA 0x7cb378 encode E8 with rel32 target 0x7d3374, and at VA 0x7cb37e are a3c48bb700. Verify each site independently from PE bytes and do not inherit a summary.
C4: exact operand token b78bc4 appears in 19 decoded rows, two of which are a3 stores; the four named sites 0x7d2dc3 0x7d2e42 0x7d3419 0x7d57d8 all decode in TSV and at least two of them load 0xb78bc4 in their strict bodies.
C5: PE imports resolve IAT addresses 0x7e1278 and 0x7e12a4 to DLL and symbol names if present; if either cannot be resolved, state unresolved rather than asserting allocator identity.

Materials:
PE /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
TSV /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
Symbols /home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.
Executor results are claims only at /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r307a/cardA/result.txt and /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r307a/cardB/result.txt.

Method: one Python script at /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r307a/audit/audit.py performing one streaming TSV pass plus bounded PE and symbols reads, output /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r307a/audit/audit_out.txt. For each C1 through C5 print PASS or REFUTED with the exact rows and raw bytes behind the verdict. In particular resolve C3 by direct PE byte reads and do not inherit an inconsistent summary. Print PE hash, TSV hash, symbols hash, row count, output CR count and output backtick count. No gamemd launch, no whole-text detail disassembly, no runtime claim. All files LF only, zero CR and zero backticks.
