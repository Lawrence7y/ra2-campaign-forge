# R497 main-session correction to cardA (Rule D)

CardA claimed four disp32=0x822cf1 references were `[eax+0x822cf1]` field accesses (3 jmp + 1 add), based on standalone detail decodes at 0x4d1c04/0x705e14/0x71c308/0x71c47b. Main-session recompute proves those standalone decodes are **address-alignment artifacts**: each `ff a0`/`00 a0` byte pair straddles the last byte of a preceding control-transfer rel32 and the opcode of a `mov al, moffs` instruction.

Authoritative decodes from the preceding instruction boundary:
- 0x4d1c00 `e8 6b d1 fd ff` call 0x4aed70 -> 0x4d1c05 `a0 f1 2c 82 00` `mov al, byte ptr [0x822cf1]`, then `84 c0` `test al, al`
- 0x705e0f `0f 84 ed 07 00 00` je 0x706602 -> 0x705e15 `a0 f1 2c 82 00` `mov al, byte ptr [0x822cf1]`, later `88 44 24 1b` `mov byte ptr [esp+0x1b], al`
- 0x71c304 `e8 67 2a d9 ff` call 0x4aed70 -> 0x71c309 `a0 f1 2c 82 00` `mov al, byte ptr [0x822cf1]`, then `test al, al`
- 0x71c477 `e8 f4 28 d9 ff` call 0x4aed70 -> 0x71c47c `a0 f1 2c 82 00` `mov al, byte ptr [0x822cf1]`, then `test al, al`

Facts retained: E8 inbound to 0x4aed70 = 166 (raw exact); 0x822cf1 byte = 0x01; 64-dword window has 0 .text pointers. Revised verdict: H1 (function pointer table) excluded; H2 (object field) **not supported**; the four sites read an absolute byte flag at 0x822cf1 (three gate on it after call 0x4aed70, one copies it to stack), so classify as H4_ABSOLUTE_FLAG_BYTE_READ. R496's `jmp [eax+0x822cf1]` claim is also affected by this alignment artifact and must be flagged for recheck. CardB verdict H2 (heterogeneous jump-table family) unaffected: 30/30 recompute PASS.

Evidence: _r497/correction_recompute.py/.json/.out (25/25 PASS), _r497/main_recompute.py (24/24 PASS), _r497/ruleD_recompute.py (30/30 PASS).
