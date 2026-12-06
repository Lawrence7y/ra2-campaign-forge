# R376 FINAL VERDICT

## Question and method

Two independent static questions on `ra2bench/gamemd.exe` (sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`), no runtime claims, no gamemd.exe launch:

1. What are the branch arms at `0x7cbe81` / `0x7cbe92` reached from the arg3 test at `0x7cbe3e` / `0x7cbe54` (R375 card A follow-up)?
2. Can the R375 mid-instruction labels at `0x648340`, `0x6291d0`, `0x62d760` be reproduced from raw bytes, and is there direct-call evidence for their owners (R375 card B follow-up)?

## Task 2232 (card A) - WORK ITEM 1: VERDICT H2

- requested 80 turns, actual 13 harness turns (SUMMARY_A.md reports 11; wait_subagents reports 13), no OVERTIME, executor `work/cn:hy4flash-free`.
- Both arms push two `.data` range bounds and call the same helper `0x7cbed3`:
  - `0x7cbe81: push 0x815dd0; push 0x815dc0; call 0x7cbed3`
  - `0x7cbe92: push 0x815ddc; push 0x815dd4; call 0x7cbed3`
  - byte-resynchronized E8 sites are `0x7cbe8b` (`e843000000`) and `0x7cbe9c` (`e832000000`); the card's cited `0x7cbe89`/`0x7cbe9a` were 2 bytes early and are corrected here.
- Helper `0x7cbed3` is a callback-chain walker: `mov esi,[esp+8]; cmp esi,[esp+0xc]; jae ...; mov eax,[esi]; test eax,eax; je ...; call eax; add esi,4; jmp ...`.
- Table contents read from raw bytes: `[0x815dc0,0x815dd0)` = `0x0, 0x7cb3e5, 0x7d5791, 0x7de12f`; `[0x815dd4,0x815ddc)` = `0x0, 0x7d9fbd`; all nonzero entries resolve to `.text`.
- Distinguishing observation: the two arms do not merely log strings; both invoke a dword-table walker that performs indirect calls, so H2 (state cleanup / callback-chain termination) is supported over H1 (plain status logging). The nonzero arg3 arm additionally has `test ebx,ebx` at `0x7cbea3` and a second call `0x7cbeca` at `0x7cbea8`, which is a real structural difference between the arms.

## Task 2233 (card B) - WORK ITEM 2: VERDICT H3 (with caveat)

- requested 80 turns, actual 32 harness turns (SUMMARY_B.md reports 29; wait_subagents reports 32), **OVERTIME 11.6 min vs 8 min budget**; executor `work/cn:hy4flash-free`.
- `0x648340` is not a swept instruction start: it is byte offset 5 inside the 6-byte `add byte ptr [eax-0x3c6f6f70], dl` (`0090909090c3`) starting at `0x64833b`. At `0x648340` itself a standalone `ret` (`c3`) also decodes cleanly; the interior attribution is sweep-dependent and the R375 label reproduces.
- `0x6291d0` is an exact start: `mov eax,[0xac4914]` (`a11449ac00`), preceded by `ret` at `0x6291cc` (4 bytes). `0x62d760` is an exact start: `ret` (`c3`), preceded by `ret` at `0x62d752` (14 bytes).
- Raw E8 rel32 scan of the full `.text` (4,063,232 bytes, disasm_lite sweep of 2,632,533 starts plus raw crosscheck) gives zero direct E8 calls to any of the three VAs. `symbols.json` has no hit at any of the three.
- Caveat: executor's H3 text says the data are decidable but neither H1 nor H2 holds as stated; retained as H3 (none of the stated hypotheses) rather than claimed as genuine undecidability.

## Lead independent recompute

`_r376/lead/lead_recompute.py` / `.txt`: **44/44 PASS, 0 FAIL**. Independent capstone decode from raw bytes, disasm_lite for broad sweeps and detail only on narrow windows. It verifies file hash, PE layout, all positive/negative controls, arm boundary and call targets, helper loop instructions, both `.data` tables, three VA boundary statuses, candidate starts, global address, zero E8 xrefs, and cross-checks both executor JSON verdicts.

## Hygiene

No gamemd.exe launch, no whole-`.text` `detail=True`, no dynamic inference, no edits to gates/FACT_INDEX, no orphan processes. Artifacts only in `_r376/cardA`, `_r376/cardB`, `_r376/lead`. The accidental `rm -rf` of the `_cards/_cards` self-symlink was restored immediately; all 1174 card files remain present and the symlink now points to the canonical cards directory again.
