# R317 static main-attack evidence

Round question 1: is 0x7cfb13 a self-contained pool allocator, or does it delegate to the global allocator 0x7c946e? Discriminator: exact HeapAlloc IAT operands and outbound call edges inside the body.

Round question 2: are the two callers of the 0x7d06e8 callback thunk at 0x7d1063 and 0x7d33df installers of an alternate hook, or merely invokers? Discriminator: direct call edges and writes to global 0xb782c8.

## Measured results

- Target sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
- ImageBase 0x400000; .text VA 0x401000, raw 0x1000, VSize 0x3df38d, RawSize 0x3e0000. No .idata section; imports are in .rdata.
- Q1 verdict: self-contained pool allocator body, no delegation to 0x7c946e. Body 0x7cfb13..0x7cfe1b inclusive: 275 decoded instructions, 777 bytes, first and only ret c3 at 0x7cfe1b. Exact-token counts inside the body for 0x87c584, 0xb78b9c, 0x7e1278, 0x7c946e, 0x7cd9f5, 0x7cda56 are all zero. Two outbound helper calls: e838020000 at 0x7cfbdf to 0x7cfe1c and e8da020000 at 0x7cfbee to 0x7cfecd. Direct call xrefs to 0x7cfb13: 3 at 0x7c9484, 0x7d0fb6, 0x7d33ab. The R316 claim of three HeapAlloc calls inside 0x7cfb13 is an out-of-body attribution artifact. Setup pair 0x7cf762 (a184c58700) and 0x7cf778 (a384c58700) are outside the body.
- Q2 verdict: both callers are invokers, not installers. 0x7d0f45..0x7d107c calls 0x7d06e8 at 0x7d1063 with e880f6ffff after gate cmp dword ptr [0xb782c4],0 at 0x7d1059; 0x7d3374..0x7d33fc calls at 0x7d33df with e804d3ffff after the same gate at 0x7d33d5. Neither references 0x7d06be or 0xb782c8. Direct call xrefs to 0x7d06e8: 3 at 0x7c9461, 0x7d1063, 0x7d33df; to 0x7d06be: 0. Sole write to 0xb782c8 across .text is a3c882b700 at 0x7d06d2 inside the setter.

## Provenance and controls

- Free executor 1891 (R317-A, 21 turns, 7.35 min) delivered _r317/cardA/evidence.py, evidence.json, AUDIT.md, no overtime.
- Free executor 1892 (R317-B, 23 turns, 6.78 min) delivered _r317/cardB/evidence.py, evidence.json, AUDIT.md, no overtime.
- Free auditor 1893 (R317-AUD) delivered _r317/audit/verify.py and VERIFY.json with 11 of 11 checks PASS. Its re-tool wait was stopped after the child completed; no orphan wait process remains.
- Lead rule-D recomputation in _r317/lead/lead_ruleD.txt re-derived the hash, PE anchors, body extents, token counts, all call xrefs, both call sites, gates, and the unique slot write from raw bytes. All 15 controls PASS. Wide scans used disasm_lite in 64KB chunks; detail decoding was limited to target functions. No whole-text detail, no game launch, no dynamic values, no gate or FACT_INDEX change.
