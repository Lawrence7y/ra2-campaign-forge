# R311 Auditor: caller families and destructor body

Role: auditor, family hy4, model work/cn:hy4flash-free. Static only, no game launch. Requested 80 turns, deliver as soon as reproducible.

Audit two executor claims against _r311/cardA/result.txt and _r311/cardB/result.txt using one Python script _r311/audit/evidence.py and one invocation producing _r311/audit/AUDIT.md.

Claim A1: there are exactly 18 direct call xrefs to 0x7d140b, including 0x7c9cce, 0x7cb49d, 0x7cb4aa and 0x7cb915. Claim A2: by the nearest-earlier-ret-plus-one enclosing function predicate, there are 16 enclosing starts, one lifecycle-linked start 0x7d482c with a +0x50 and 0x87cb20 write, and 15 other starts with no sentinel, no lifecycle call and no +0x50 write. Executor verdict H2 means multiple static families.

Claim B1: 0x7d1472 has zero direct call and jmp xrefs and zero token hits outside its own decoded row. Claim B2: its 62-row strict body reads 0x87c7a8 at entry, pushes it at 0x7d1504 before an indirect call through 0x7e12ac, uses indirect slot 0x7e12b8 at 0x7d148a, and compares field +0x50 against 0x87cb20 at 0x7d14ed. Executor verdict H1 means static connection to the sentinel lifecycle.

Verify the three corpus hashes and row count, then stream _r281_lead/insn.tsv once and recompute every count with the published predicates. Check PE bytes at 0x7c9cce, 0x7cb49d, 0x7cb4aa, 0x7cb915, 0x7d1472, 0x7d1504, 0x7e12ac and 0x7e12b8. Check positive and negative controls. Report each claim as PASS, REFUTED or UNVERIFIED with the measured number and one sentence of reasoning. Do not trust executor counts. All deliverables LF only with zero CR and zero backticks. Do not modify four-piece files, gates, FACT_INDEX or executor outputs.
