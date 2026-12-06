# SUMMARY_A - S393 R393 Card A

- Actual harness turn count: **9** (budget 80; delivered early with reproducible evidence).
- Output: `_r393/carda/result.json`, `_r393/carda/evidence.txt` (single Python pass).
- SHA256 verified: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`; ImageBase `0x400000`; `.text`/`.data` mapping matches controls.
- `0xb78a80` and `0xb78b80` are in `.data` virtual tail beyond raw_size: **no raw bytes**.
- Raw dword census: `0xb78a80` = 38 hits, `0xb78b80` = 21 hits, `0xdeadbeef` = 0.
- Full `.text` disasm_lite scan: 1150117 instructions, 38 hits (all classified).
- **Verdict: H1** - Static WRITEs exist on both sides of the 0xb78a80 chain: 0x7d3164/0x7d31fc/0x7d9465 push 0x480, call 0x7c9430, and store the returned base into [0xb78a80] or [ebx*4+0xb78a80] while initializing each 0x24-byte (36-byte) object at +0/-1, +4/0, +8/0 and +5/0xa; 0x7d951f then writes field +0 (`mov [eax+esi],ebx`, eax=[slot], esi=(idx&31)*36), 0x7d5674/0x7d9696 write +4 and 0x7d96eb increments +8. Field +0xc has no static MOV store: 0x7d96e5 passes &obj+0xc to InitializeCriticalSection via IAT 0x7e11f4.
- Field writes: +0 @ `0x7d951f`; +4 @ `0x7d5674`, `0x7d9696`; +8 @ `0x7d96eb`; +0xc has no static MOV store, only `InitializeCriticalSection(&obj+0xc)` via IAT `0x7e11f4`.
- Primary allocation chains (0xb78a80): `0x7d3164`, `0x7d31fc`, `0x7d9465` each `push 0x480; call 0x7c9430`, store base to `[0xb78a80]` / `[ebx*4+0xb78a80]`, add `0x20` to count `[0xb78b80]`, and init 36-byte objects (`+0=-1`, `+4=0`, `+8=0`, `+5=0xa`).
- Separate handle array: `0x87c2a8` gets a 24-byte object from `0x7cd9f5` (`push 0x18; call 0x7c9430`), stored by `0x7cda38` (`mov [esi],edi`) -- **not** the `0xb78a80` pointer table.
- All invariants: **PASS**.
