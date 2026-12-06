# R378 FINAL VERDICT

Date: 2026-12-06. Static-only round on t628. No gamemd.exe launch, no dynamic inference, no whole-text detail disassembly, no gate/FACT_INDEX edits.

## Delivered work items

Task 2240 (S378-R378-A, magpie-anthropic/work/cn:hy4flash-free, 80 requested / 23 harness turns (result.json self-reported 17), no OVERTIME): callback-walker table entries at 0x815dc4/0x815dc8/0x815dcc/0x815dd8 hold 0x7cb3e5, 0x7d5791, 0x7de12f, 0x7d9fbd. All four are exact function-entry instruction boundaries (the preceding byte is 0xc3 ret in each case), with three distinct first-instruction shapes: direct call + flag check, push/push prologue + call, and mov-from-global + push/push. No direct E8/E9 call xrefs to any of them; they are referenced as data pointers and dispatched indirectly by the walker's `call eax`. Verdict H2 (mixed/unrelated), not a single cleanup family.

Task 2241 (S378-R378-B, magpie-anthropic/work/cn:hy4flash-free, 80 requested / 14 harness turns (result.json self-reported 9), no OVERTIME): PE import resolution gives IAT 0x7e11ec = KERNEL32.dll!LeaveCriticalSection, uniquely. The 0x7cda56 path is `push ebp; mov ebp,esp; mov eax,[ebp+8]; push dword ptr [eax*4+0x87c2a8]; call dword ptr [0x7e11ec]; pop ebp; ret`. Index 0x0d selects dword #13 at 0x87c2dc = 0xb78280. The caller is `0x7cbeca: push 0xd; 0x7cbecc: call 0x7cda56`. A byte-accurate E8 rel32 scan verified 71 detail-confirmed direct callers to 0x7cda56 with pushed immediates 0x1b, 0x13, 0x09, ... Verdict H1 (critical-section release through a 4-byte-strided slot table); H2 logging/error formatting is contradicted by the actual import symbol.

## Lead independent recompute

`_r378/lead/lead_recompute.py` / `.txt`: 63/63 PASS, 0 FAIL. Independently verifies file hash, PE layout, all R377/R378 byte anchors, section mapping, dword pointer values, exact entry boundaries, first-instruction semantics, leaf/wrapper shape, zero direct xrefs to the four data pointers, both arms calling 0x7cbed3, IAT symbol, 0x87c2a8 table bytes, negative controls.

`_r378/lead/lead_recompute_supplement.txt`: verifies the 71-caller count, index-13 slot bytes, the four preceding-ret boundary claims, and both executor verdict labels. One check (cardB's initial control-fail label) was superseded when cardB self-corrected that control; all substantive checks pass.

## Executor defects found and dispositioned

- CardA: its first chunked disasm_lite sweep desynchronized on embedded non-code bytes and briefly reported a control FAIL; the executor corrected this with a byte-level E8/E9 rel32 scan plus narrow detail verification and finished 25/25 PASS. Final result lists four direct callers of 0x7cbed3: 0x7cbdc4, 0x7cbdd3, 0x7cbe8b, 0x7cbe9c. Lead recompute independently confirms the two branch arms and the four data-pointer boundary facts.
- CardB: initially reported `plus_0x10000_rejected` as FAIL because the card expected 0x7cda56+0x10000 to be unmapped; it is still inside .text. The executor corrected the control to reject by byte-pattern and zero E8 xrefs; final 14/14 PASS.

## Known limits / next questions

- No runtime order or ownership is claimed. The 71 callers of 0x7cda56 and their immediate arguments are static facts only.
- The 0x87c2a8 table has no visible bounds check in the decoded helper; the runtime extent of valid slot indices remains unresolved.
- The owner of the 0x815dc0/0x815dd4 tables and the precise semantics of the four indirect callbacks remain unresolved; next round should trace callers of the two push sites and the 0xb78bXX globals that the walker writes.
