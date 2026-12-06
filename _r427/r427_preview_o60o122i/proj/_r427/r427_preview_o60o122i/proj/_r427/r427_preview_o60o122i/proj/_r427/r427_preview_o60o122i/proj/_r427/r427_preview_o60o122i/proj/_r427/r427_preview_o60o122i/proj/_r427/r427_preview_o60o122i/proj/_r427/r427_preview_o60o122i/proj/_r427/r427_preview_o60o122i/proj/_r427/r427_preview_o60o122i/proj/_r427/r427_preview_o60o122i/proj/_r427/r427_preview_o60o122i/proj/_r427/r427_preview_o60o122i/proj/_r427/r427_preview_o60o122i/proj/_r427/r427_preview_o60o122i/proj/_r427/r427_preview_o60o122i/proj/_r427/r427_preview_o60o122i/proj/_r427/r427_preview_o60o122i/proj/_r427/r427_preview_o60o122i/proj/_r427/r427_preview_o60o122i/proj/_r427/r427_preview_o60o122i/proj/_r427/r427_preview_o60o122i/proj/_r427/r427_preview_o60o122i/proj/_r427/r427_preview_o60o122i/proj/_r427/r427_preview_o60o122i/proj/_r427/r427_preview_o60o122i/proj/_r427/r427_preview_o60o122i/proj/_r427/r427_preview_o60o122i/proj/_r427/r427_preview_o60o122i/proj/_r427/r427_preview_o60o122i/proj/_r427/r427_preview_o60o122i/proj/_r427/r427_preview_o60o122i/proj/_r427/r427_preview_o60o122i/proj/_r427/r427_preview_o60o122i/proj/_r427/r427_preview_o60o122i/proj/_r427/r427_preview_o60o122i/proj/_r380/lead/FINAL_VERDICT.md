# R380 Final Verdict

- Baseline sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`.
- Static only: no gamemd.exe launch, no whole-text detail disassembly, no runtime claims, no gate/FACT_INDEX edits.

## Card A (task 2246)

H2 distinct families. `0x815da4/0x815da8/0x815dbc` are pushed by the `0x7cbdaf` family into walker `0x7cbed3` with bounds `[0x815da8,0x815dbc)` and `[0x815da4,0x812000)`. `0x815dc0/0x815dd4` are pushed by the `0x7cbe1c` family arms with bounds `[0x815dc0,0x815dd0)` and `[0x815dd4,0x815ddc)`. Each base has exactly one raw dword reference. `0x7caed3` is not the same walker. `0x815de8` onward is RTTI/ASCII data outside all pushed ranges.

## Card B (task 2247)

H2 shared global state. The 19 + 20 raw dword occurrences of `0xb78bac`/`0xb78bb0` were all resynchronized and detail-decoded into four ret-bounded function groups: `0x7cca34` (2 accesses), `0x7ccb2e` (29), `0x7ccf44` (1), `0x7ccffc` (7). None contains the four walker call sites, and no single esi/edi owner pointer is supported.

## Lead recompute

`_r380/lead/lead_recompute.py`: 68 PASS, 0 FAIL. Includes hash/PE/BSS controls, card A table dwords and unique push sites, walker byte comparison, all 39 card-B instruction decodes, four function starts, 17 E8/E9 xref counts, and 7 negative controls.

## Dispatch record

- Task 2246 (S380-R380-A), HY4-free, requested 80, harness 45 turns, self-reported 20, no OVERTIME.
- Task 2247 (S380-R380-B), HY4-free, requested 80, harness 40 turns, self-reported 20, no OVERTIME.

## Four-piece hygiene

WX backups plus SHA/CR assertions written before one-shot append. Final CR: R14_COMMON 1081, LEDGER 337, LEAD_LOCK 137, STATUS_BOARD 0, BOARD_ARCHIVE 2952. Board 258 lines after archiving R332/R333.
