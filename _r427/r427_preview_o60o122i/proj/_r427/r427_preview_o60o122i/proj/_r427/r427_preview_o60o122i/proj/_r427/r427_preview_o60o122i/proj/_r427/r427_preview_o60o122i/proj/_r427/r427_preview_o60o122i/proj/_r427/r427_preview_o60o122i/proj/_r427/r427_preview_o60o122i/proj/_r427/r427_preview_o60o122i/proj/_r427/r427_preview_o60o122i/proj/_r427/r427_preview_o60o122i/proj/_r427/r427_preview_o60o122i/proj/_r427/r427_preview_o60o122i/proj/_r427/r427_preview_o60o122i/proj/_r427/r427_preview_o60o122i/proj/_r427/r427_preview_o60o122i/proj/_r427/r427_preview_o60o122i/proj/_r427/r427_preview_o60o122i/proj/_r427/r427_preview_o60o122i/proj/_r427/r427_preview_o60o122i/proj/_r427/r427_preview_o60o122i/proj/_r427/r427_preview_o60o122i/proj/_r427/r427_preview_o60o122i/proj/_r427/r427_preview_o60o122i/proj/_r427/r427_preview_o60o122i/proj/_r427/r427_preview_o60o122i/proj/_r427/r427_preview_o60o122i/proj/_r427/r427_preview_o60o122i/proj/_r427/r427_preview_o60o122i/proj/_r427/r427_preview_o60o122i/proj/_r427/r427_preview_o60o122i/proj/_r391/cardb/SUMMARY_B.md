# S391 R391 Card B Summary

- **Verdict: H2 — no statically locatable indirect write path.**
- A real indirect writer must materialize 0x87c2a4 in a register or a data slot before a store through that register; the bounded scan finds zero such loads and zero such slots, while all four raw dword occurrences are consumed as disp32 bytes of cmp dword ptr [0x87c2a4],1 and every register-indirect write seen in the read-site windows has an unrelated, unresolvable EA.
- SHA256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (matches expected).
- .text disasm_lite: 1394300 instructions, 139 skipdata events; exactly 4 hits, all `cmp dword ptr [0x87c2a4], 1`.
- Immediate loads of 0x87c2a4 into a register: **0**. Raw pointer slots: **0** (all 4 dwords are cmp disp32 bytes).
- Detail-decoded 512-byte windows around each read site: 35 register-indirect write destinations total, **0** resolving to 0x87c2a4.
- WRITE candidates after detail verification: **0**.
- Positive controls: dword offsets and four instruction-start delta checks PASS. Card bytes16 literals are internally inconsistent with the instruction-start statement; mismatches recorded, no verdict fabricated.
- Negative controls: +0x10000 dword count 0, targeted hits 0, shifted VAs decode non-branch; 0xdeadbeef unmapped with 0 raw dwords; fabricated symbol 0 hits.
- Invariants: 22/22 PASS.
- Actual harness tool-call turns: **10** (1 card read + 9 Bash rounds, including two failed attempts).
- Artifacts: `_r391/cardb/result.json`, `_r391/cardb/evidence.txt`, `_r391/cardb/SUMMARY_B.md`.
