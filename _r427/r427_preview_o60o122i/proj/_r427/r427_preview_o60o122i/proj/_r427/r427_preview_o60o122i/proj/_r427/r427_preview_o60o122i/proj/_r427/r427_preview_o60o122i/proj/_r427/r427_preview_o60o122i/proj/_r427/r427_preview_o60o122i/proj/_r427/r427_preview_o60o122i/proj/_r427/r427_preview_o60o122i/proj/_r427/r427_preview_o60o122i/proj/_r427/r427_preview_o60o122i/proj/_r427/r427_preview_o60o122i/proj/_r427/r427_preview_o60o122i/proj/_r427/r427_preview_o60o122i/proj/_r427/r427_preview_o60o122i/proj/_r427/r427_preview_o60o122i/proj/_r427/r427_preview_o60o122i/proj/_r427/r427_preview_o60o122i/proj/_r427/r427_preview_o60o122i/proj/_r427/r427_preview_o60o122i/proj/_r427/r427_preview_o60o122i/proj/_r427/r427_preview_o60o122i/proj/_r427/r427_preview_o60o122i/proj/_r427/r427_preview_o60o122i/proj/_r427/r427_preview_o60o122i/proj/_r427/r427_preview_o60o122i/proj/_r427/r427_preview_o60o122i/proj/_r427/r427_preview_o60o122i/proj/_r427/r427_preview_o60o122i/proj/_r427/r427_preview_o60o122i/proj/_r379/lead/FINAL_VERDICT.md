# R379 FINAL VERDICT

Date: 2026-12-06. Static-only round on t628. No gamemd.exe launch, no dynamic inference, no whole-text detail disassembly, no gate/FACT_INDEX edits.

## Delivered work items

Task 2243 (S379-R379-A, magpie-anthropic/work/cn:hy4flash-free, 80 requested / 29 harness turns (self-reported 13), 4.18 min, no OVERTIME): four direct callers of walker 0x7cbed3 are 0x7cbdc4, 0x7cbdd3, 0x7cbe8b, 0x7cbe9c, split into two enclosing functions: 0x7cbdaf group (body 0x7cbdb8, pushing 0x815da8/0x815dbc and 0x815da4/0x812000) and 0x7cbe1c group (pushing 0x815dc0/0x815dd0 and 0x815dd4/0x815ddc). All 54 detail-verified reads/writes of BSS globals 0xb78bac/0xb78bb0 lie outside both call-site functions. Verdict H2 (independent mechanisms; no single shared object/cleanup owner model). 25/25 invariants PASS, 16 positive + 4 negative controls PASS, fabricated symbol zero hits.

Task 2244 (S379-R379-B, magpie-anthropic/work/cn:hy4flash-free, 80 requested / 51 harness turns (self-reported 19), 15.93 min, OVERTIME noted): 0x87c2a8 40-slot dword table has four nonzero entries 1->0xb78238, 9->0xb78268, 13->0xb78280, 17->0xb78250 (fourth was not in the prompt; independently confirmed in raw bytes). All four targets are BSS-only (no raw bytes beyond .data raw-end 0x87e000). Lazy initializer 0x7cd9f5 tests slot zero, allocates 0x18 bytes via 0x7c9430, calls KERNEL32.dll!InitializeCriticalSection (IAT 0x7e11f4), writes pointer back to slot. 0x7cd960 initializes slots 17/13/9/1. Teardown 0x7cd989 uses cmp esi,0x87c368 (48 dwords) as bound and calls DeleteCriticalSection plus free. Helper 0x7cda56 and its 71 direct callers have no numeric index bound; caller 0x7cb468 checks constant address bound 0x87c1b0. Verdict H1 (bounded critical-section array with sparse file-image preload and lazy per-index init). 19/19 invariants PASS, all controls PASS.

## Lead independent recompute

_r379/lead/lead_recompute.py / .txt: 28/28 PASS, 0 FAIL. Independently verifies file hash, PE layout, BSS boundaries, all byte anchors, four nonzero slots, both IAT symbols, helper decode, lazy-init cmp and 0x18 alloc, special-slot pointers, teardown bound bytes and value, four walker callers, 71 LeaveCriticalSection callers, fabricated symbol zero hits. One initial recompute discrepancy (capstone trailing space on ret) was a display artifact only; stripped-token rerun is clean.

Note: CardB's elapsed time exceeded its 8-min budget (15.93 min, OVERTIME recorded by harness). All evidence was delivered in-band and recomputed by lead; no leftover child processes after wait_subagents.

## Secondary gate retest (lead, in-band)

check_disc.py current state: 2 FAIL (C16 per-section floor hollowed: ids 348/350; C16b 249 unpinned sections > 2). R137-era "5 FAIL" description is stale. C11 loadable-registry 12 never-FAIL ids confirmed: [3,4,11,12,13,14,15,17,22,26,27,28] (includes R378-listed 3/4/22/27/28). C7 shape census: exists=0, bytes=0, none=0, grep=24, grepcount=3, rows=4. C20 three-way ledger path all resolve to R17_R131_FACTINDEX_V657/FACT_INDEX.tsv with pointer state ok.

## Known limits / next questions

- No runtime order, ownership lifetime, or structure content claimed; all BSS targets have no file bytes.
- No single contiguous init routine for all slots was found; slot values are sparse preload plus lazy per-index init.
- The two walker call-site function families and the BSS global consumers are distinct; their precise relationship to the CRITICAL_SECTION array is unresolved.
- Next round: trace the 0x7c9430 allocator and 0x7cb468 bound-check callers; examine 0x7cbdb8 family pushed tables 0x815da4/0x815da8/0x815dbc; resolve gate C16/C16b re-pin policy (business-only, not meta-audit).
