# R312 Auditor: reachability and copy-on-write claims

Role: auditor, family hy4, model work/cn:hy4flash-free. Static only, no game launch. Requested 80 turns, deliver as soon as reproducible.

Audit two executor claims against _r312/cardA/result.txt and _r312/cardB/result.txt using one Python script _r312/audit/evidence.py and one invocation producing _r312/audit/AUDIT.md.

Claim A1: 0x7d1472 has zero direct call and jmp xrefs. Claim A2: 0x7dcec2 and 0x7dceda are indirect jmps through 0x7e12ac and 0x7e12b8, the eight dwords in the two slot windows are 0x410d58, 0x410d38, 0x410d7c, 0x410d8c, 0x410d8c, 0x410d9a, 0x410dae and 0x410dc0, none equal 0x7d1472, and executor verdict H2 means no additional static reachability through those slot tables.

Claim B1: the 0x87cb20 token has exactly three decoded rows 0x7d13fc, 0x7d14ed and 0x7d4888. Claim B2: the strict body containing 0x7d482c has 0x7d4888 mov edi 0x87cb20, 0x7d488d compare [esi+0x50] with edi, 0x7d4890 jne 0x7d48b9, 0x7c9430 allocation, 0x7d48a0 mov [esi+0x50] eax, and 0x7d48b1 call 0x7d0a20 with old 0x87cb20 as argument; the destructor-style body at 0x7d14ed compares +0x50 with 0x87cb20 and skips free when equal. Executor verdict H1 means copy-on-write install.

Verify the three corpus hashes and the 1392706 row count, then stream _r281_lead/insn.tsv once with bounded memory and recompute every count. Check bounded PE bytes at 0x7dcec2, 0x7dceda, 0x7e12ac, 0x7e12b8, 0x7d4888, 0x7d488d, 0x7d48a0, 0x7d14ed and 0x7d13fc. Check positive and negative controls. Report each claim as PASS, REFUTED or UNVERIFIED with the measured number and one sentence of reasoning. Do not trust executor counts. All deliverables LF only with zero CR and zero backticks. Do not modify four-piece files, gates, FACT_INDEX or executor outputs.
