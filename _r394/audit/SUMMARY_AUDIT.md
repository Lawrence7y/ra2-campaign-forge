# S394 R394 Audit — cross-family verification (hy4 audit)

Target `ra2bench/gamemd.exe`, sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (4825360 B), ImageBase `0x400000`.
Only `_r394/audit/` written. No gamemd.exe launch. Narrow-window `detail=True`; whole-text `disasm_lite` 64KB streaming with skipdata + byte-wise resync. Actual harness turns used: **15** Bash/tool turns (final non-tool report excluded); 5 failed attempts honestly recorded (3 pefile constructor errors, 1 raw-bounds, 1 struct-unpack). Artifacts written in turn 13, corrected in turns 14-15.

## Audit table

| Item | Verdict | Exact evidence |
|---|---|---|
| A1 | CONFIRMED | `0x7c9430` 18 B `ff 35 c4 82 b7 00 ff 74 24 08 e8 03 00 00 00 59 59 c3`; `0x7c943a e8 03 00 00 00` -> `0x7c943a+5+3=0x7c9442` |
| A2 | CONFIRMED | `0x7c944d e8 1c 00 00 00` -> `0x7c9452+0x1c=0x7c946e`; `0x7c9461 e8 82 72 00 00` -> `0x7c9466+0x7282=0x7d06e8` |
| A3 | CONFIRMED | `0x7d06e8 a1 c8 82 b7 00 mov eax,[0xb782c8]`, `0x7d06f5 ff d0 call eax`; IAT exact `0xb782c8=UNRESOLVED` (unbacked .data static global), HeapAlloc exists elsewhere in PE but not here -> register-indirect callback thunk, not IAT alloc API |
| A4 | QUALIFIED | three `call 0x7c9430` at `0x7d3172 / 0x7d3206 / 0x7d946b` recompute OK; actual push insns `0x7d316d / 0x7d3201 / 0x7d946a` differ from card addrs; `0x7c9436 push [esp+8]` literally reads the 0x480 to forward it |
| B1 | QUALIFIED | `0x7d95c3 3b 05 80 8b b7 00 cmp eax,[0xb78b80]`, `0x7d95c9 73 1f`->`0x7d95ea`; `0x7d94c9 3b 0d 80 8b b7 00 cmp ecx,[0xb78b80]`, `0x7d94d0 73 55`->`0x7d9527`; cmp compares, does not load register |
| B2 | CONFIRMED | `0x7d318c c7 05 .. 20 00 00 00` mov WRITE; `0x7d3210` and `0x7d9475` `83 05 .. 20` add RMW WRITE |
| B3 | CONFIRMED | raw dword census `0xb78a80=38`, `0xb78b80=21`; negatives `0xdeadbeef=0`, `0x1349c0de=0` |
| B4 | QUALIFIED | full scan `1,394,300` instr (62 chunks, skipdata, resync), `0xb78a80=38`, `0xb78b80=21`, `0x7c9430` direct callers `=54`; cards' 1,184,653 / 1,125,407 are early-stop undercounts; refutes A's 11 callers & zero 0xb78a80 refs |
| B5 | CONFIRMED (Card A) | raw bytes at `0x7d94c4`: `8b 4c 24 04 56 3b 0d 80 8b b7 00 57 73 55 8b c1` — exactly Card A string; Card B mis-transcription REFUTED |

## Main distinguishing sentences

- **Card A (H1 core confirmed, support partly refuted):** The allocator chain is a genuine indirect callback thunk (`mov eax,[0xb782c8]` / `call eax`, no IAT/HeapAlloc slot at 0xb782c8), yet its "11 callers / zero 0xb78a80 refs" support numbers collapse under a resynced scan to **54 / 38**.
- **Card B (H1 core confirmed, count & claim refuted):** The bound check and three `0xb78b80` writes census out correctly (**38/21**), but its **1,125,407** instruction count is an early-stop undercount and its control-string mismatch allegation is contradicted by the file bytes.

## Counting-basis note (B4)

`disasm_lite` returns on undecodable bytes without advancing; a fixed-64KB-chunk loop that only advances by decoded size silently truncates each chunk at its first bad byte. With `skipdata=True` plus byte-wise resync the full `.text` yields **1,394,300** instructions / 139 skipdata bytes — consistent with the project's documented full-resync figure. No fabricated winner declared between the two card's undercounts; both are reported as measurement snapshots with their basis.
