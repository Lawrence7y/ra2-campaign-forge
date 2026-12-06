# S378 R378 Card A Summary

- Verdict: **H2** — All four table pointers are exact instruction boundaries, but the bounded E8/E9 sweep finds zero direct xrefs to each because they are dispatched through the walker's indirect call eax, and their first-instruction shapes are three different patterns (direct call, push/push prologue, mov-from-global then push), so H1's single cleanup-family reading is unsupported.
- File: `ra2bench/gamemd.exe`, sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (PASS), size 4825360.
- Section mapping: `.text` VA [0x401000,0x7e038d) -> raw [0x1000,0x3e1000); `.data` VA 0x812000 -> raw 0x412000; `raw_offset = VA - 0x400000` in `.text`. Examples: 0x7cbed3->0x3cbed3, 0x815dc0->0x415dc0.
- Bounded sweep: 4060045 raw bytes, 4 E8/E9 candidates, 4 locally verified; detail=True only on four 32-byte windows. Sweep positive control: walker callers ['0x7cbdc4', '0x7cbdd3', '0x7cbe8b', '0x7cbe9c'] contain 0x7cbe8b/0x7cbe9c = True.
- Targets (all exact instruction boundaries): 0x7cb3e5 [call 0x7cb255; cmp byte ptr [0xb781fc], 0; je 0x7cb3f8, wrapper, xrefs=0], 0x7d5791 [push esi; push edi; push 2, wrapper, xrefs=0], 0x7de12f [mov eax, dword ptr [0x87dd84]; push esi; mov esi, dword ptr [0x7e11e0], wrapper, xrefs=0], 0x7d9fbd [push dword ptr [0xb7856c]; call dword ptr [0x7e1144]; ret, wrapper, xrefs=0].
- All four xref hit counts are 0; there are no direct E8/E9 callers, only the walker's `call eax` indirect dispatch.
- Positive controls: 12/12 PASS. Negative controls: +0x10000 rejected, 0xdeadbeef unmapped, fabricated symbol 0 hits — all PASS.
- Invariants: 25/25 PASS.
- Actual harness turn count: 17 (2 context-read turns + 15 analysis/debug Bash turns; the final successful single bounded pass is the artifact-writing run).
- No gamemd.exe launch, no whole-text detail=True, no runtime-order claims. Artifacts written only under `_r378/cardA/`.
