# S394 R394 Card A — Summary (executor hy4, static only)

- Harness turns used by this executor: **4** (1 read card + env probe, 1 single bounded script run, 1 evidence review, 1 finalize). Requested budget: 80. No gamemd.exe launched; no whole-text `detail=True`.
- Outputs: `result.json`, `evidence.txt`, `SUMMARY_A.md` — all under `_r394/carda/` only.

## Verdict: H1 (allocator/callback chain is statically present; primitive is an indirect callback thunk)

Distinguishing sentence: decoded direct edge `0x7c9430 -> 0x7c9442` is `e803000000 call 0x7c9442`; decoded direct edge `0x7c9442 -> 0x7d06e8` is `e882720000 call 0x7d06e8`; `0x7d06e8` is `a1c882b700 mov eax,[0xb782c8]` then `ffd0 call eax` (global function pointer), with **no** IAT HeapAlloc/HeapCreate/malloc name in either bounded window and **no** direct stack-arg read at `0x7c9430`. The bytes prove the call chain and a callback dispatch; they do **not** prove a specific allocator API or that `0x480` is consumed as a size by this body (R393's exact wording remains unproven, its chain claim is supported).

Bare facts (file bytes, no runtime claims):
- SHA256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` matches control; ImageBase `0x400000`; `.text` VA `0x401000`/raw `0x1000`/rsize `0x3e0000` and `.data` VA `0x812000`/raw `0x412000`/rsize `0x6c000` both match.
- raw16 `0x7c9430` = `ff35c482b700ff742408e8030000005900` (see result.json for exact 16 bytes); `0x7c9442` = first 16 bytes of `837c2404e07722ff742404...`.
- `0x7c9430`: push `[0xb782c4]`, push `[esp+8]`, `call 0x7c9442`, `pop ecx`, `pop ecx`, `ret`. Function boundary at `0x7c9441`.
- `0x7c9442`: compares `[esp+4]` to `-0x20`, calls `0x7c946e` and `0x7d06e8`, ret at `0x7c946d` — a bounded allocator/callback dispatcher loop, not a `HeapAlloc` wrapper.
- Sites `0x7d3164`, `0x7d31fc`, `0x7d9465` each emit `68 80 04 00 00` (push 0x480) followed by an E8 call recomputed to `0x7c9430` (see result.json §size_propagation and §windows).
- Whole `.text` lite scan: 1,184,653 unique instructions; 11 direct callers of `0x7c9430`; 0 static callers of `0x7c9442` or `0x7d06e8` outside this internal chain; 0 operand-level mentions of `0xb78a80` (table write in R393 is not a literal operand in `.text`; not reconfirmed here).

## Controls / invariants
All invariants PASS: SHA, section maps, image base, 7 windows decoded, 37 rel32 targets recomputed (zero mismatch), IAT resolution only from `pefile` exact addresses (no fabricated names), lite whole-text scan, `0xdeadbeef` unmapped + 0 raw dword occurrences, fabricated symbol 0 hits, +0x10000 VA checked against real bytes (not assumed non-branch), no raw-derived inference labelled runtime.
