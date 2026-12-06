# SUMMARY B - R387 Card B

- SHA256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (PASS)
- PE ImageBase: 0x400000; .text VA 0x401000/raw 0x1000; .rdata VA 0x7e1000/raw 0x3e1000; .data VA 0x812000/raw 0x412000.
- Positive bytes: all 5 PASS (0x7cda56 expected hex is a 15-byte prefix of the 16-byte raw window; following byte ec is part of IAT disp 0x7e11ec, verified via PE imports).
- Decoded initializer 0x7cd9f5..0x7cda55 (97 bytes) reaches `ret` at 0x7cda55; single slot write `mov [esi],edi` at 0x7cda38; recursive call 0x7cda26 -> 0x7cd9f5; helper call 0x7cda44 -> 0x7cda56.
- IAT: 0x7e11f4=KERNEL32!InitializeCriticalSection, 0x7e11e8=KERNEL32!EnterCriticalSection, 0x7e11ec=KERNEL32!LeaveCriticalSection.
- Raw census: 0x87c2a8 x4 (.text), 0x87c368 x1 (.text), 0x87c4d4 x4 (.text); 0x87c368-0x87c2a8=0xc0=192 bytes=48 dwords.
- Bound check `cmp esi,0x87c368 / jl 0x7cd996` is at 0x7cd9ca/0x7cd9d0 in sibling teardown, NOT in initializer window 0x7cd9f5..0x7cda55; no compare against 48/0x30/0x87c368 in initializer.
- Verdict: **H2** - NO explicit bound in initializer; only one slot writer but bound check at 0x7cd9ca in sibling teardown
- Negative controls: +0x10000 bytes differ; 0xdeadbeef unmapped/no raw hit; fake symbol zero hits; all raw hits detail-verified; BSS-only values rejected; no runtime claims.
- Invariants: {"sha256_match": "PASS", "image_base_0x400000": "PASS", "initializer_ret_reached": "PASS", "decode_aligned": "PASS", "indexed_write_single": "PASS", "recursive_call_target": "PASS", "helper_call_target": "PASS", "iat_all_resolved": "PASS", "raw_counts": "PASS", "boundary_48": "PASS", "bound_not_in_initializer": "PASS", "all_controls": "PASS"}
- Harness turns used: 11 (card read + env + PE imports + 4 exploration/control steps + writing step + 2 self-audit/correction steps).
- Files: result.json, evidence.txt, analyze.py, SUMMARY_B.md under _r387/cardb only.
