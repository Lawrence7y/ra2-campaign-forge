# R387 FINAL VERDICT

## Card A (task 2271, S387-R387-A, HY4-free, 80 requested / 19 harness turns, [OVERTIME 9.1' vs 8.0'])
Verdict: H1 as a STATIC structure claim. 0x7d3186 mov [0xb78a80],esi writes the table base; 0x7d318c mov [0xb78b80],0x20 writes the record-count sentinel; 0x7d3196 lea eax,[esi+0x480] establishes the first-pass bound; 0x7d31af/0x7d31b7 reload and recompute the bound; 0x7d31b4 add esi,0x24 is the sole induction write; 0x7d31bc jmp 0x7d319c is the back-edge; exit at 0x7d31be. 0x480/0x24=32 rem 0, sentinel 0x20 corroborates 32 records of 0x24 bytes. Because 0xb78a80 is BSS-only (no raw bytes), this is NOT a runtime-execution observation.

Auditor A3 challenged ebx provenance: independently recomputed and CONFIRMED that ebx is written at 0x7d93b1 (xor), 0x7d9405 (lea ebx,[esi+0xc]), 0x7d941c and 0x7d9446 (mov ebx,[esp+0x10]), 0x7d9452 (inc). So the 0x7d947c lea ecx,[ebx*4+0xb78a80] uses a restored transient ebx, not a plain invariant counter. This qualifies the counter interpretation but does not affect the 0x7d3186 loop verdict.

## Card B (task 2272, S387-R387-B, HY4-free, 80 requested / 11 harness turns, no OVERTIME)
Verdict: H2. 0x7cd9f5 detail-decodes through ret at 0x7cda55; the sole slot write is 0x7cda38 mov [esi],edi; recursion at 0x7cda26 -> 0x7cd9f5; helper call at 0x7cda44 -> 0x7cda56; IAT slots resolve to KERNEL32!InitializeCriticalSection / EnterCriticalSection / LeaveCriticalSection. The 48-slot boundary 0x87c368-0x87c2a8=0xc0=48 dwords exists, and cmp esi,0x87c368 / jl 0x7cd996 is at 0x7cd9ca/0x7cd9d0 in the sibling teardown, NOT inside the initializer. No compare against 48/0x30/0x87c368 appears in 0x7cd9f5..0x7cda55. H2 stands.

## Cross-family audit (task 2273, HY4-free read-only, 5 harness turns, no OVERTIME)
A2/A3 etc. recomputed by lead: A1 QUALIFIED (two card hex strings were 15-byte prefixes, raw matches), A2 PASS, A3 QUALIFIED (multiple ebx writes confirmed), A4 QUALIFIED (static-only), B1 QUALIFIED (same 15-byte prefix issue), B2 PASS, B3 PASS, B4 QUALIFIED consistent with H2. Lead script _r387/lead/lead_recompute.py: 65/65 PASS including 5 auditor-dispute recomputations. All audit conclusions were independently recomputed from the raw binary per rule D.

## Hygiene
Static only; no gamemd.exe launch; no whole-text detail=True; no runtime inference; no gate/FACT_INDEX writes; no orphan processes.
