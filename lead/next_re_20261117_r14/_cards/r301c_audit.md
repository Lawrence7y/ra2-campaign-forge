# R301 Card C - independent audit

Role: auditor. Requested budget: 80 turns. Audit only; use HY4 audit rules. Do not launch gamemd.exe. Do not use meta-audit topics.

Independently test the R300Q claims that (1) 0xb78bc4 is a mutable object-address table pointer overwritten twice by allocator returns, (2) the loop at 0x7cb390 publishes 20 stride-0x20 object addresses 0x87bf50..0x87c1b0, and (3) among 192 C7 vptr-literal writers in 0x800000..0x8fffff none has destination or immediate in 0x87bf50..0x87c1d0. Use static bytes and decoded references only. Re-derive the key bytes and cross-reference counts with one batched evidence command; pefile for mapping, disasm_lite for wide scans, detail=True only at hit addresses. Check for contrary references or alternative interpretations that would falsify each claim. Provide per-claim PASS or FAIL, exact numerical results, positive and negative controls, and a final AUDIT_FINAL line. Write outputs under _r301c/.
