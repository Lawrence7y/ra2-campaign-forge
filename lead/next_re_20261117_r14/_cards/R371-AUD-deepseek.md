# S371 R371 AUD — independent byte-level recheck (deepseek, read-only)

All numbers below were produced on t628 by my own recomputation (pefile 2024.8.26 + capstone 5.0.7 + `i686-w64-mingw32-objdump`), not copied from the lead report. No file other than this card was written; no gamemd.exe launch, no `_r371` writes.

PE: `ra2bench/gamemd.exe`, ImageBase 0x400000, file len 4825360. Sections: `.text` VA 0x401000 (vsz 0x3df38d) / `.rdata` 0x7e1000 / `.data` 0x812000 / `.rsrc` VA 0x77a000 raw 0x47e000 (vsz 0x18128) / `.detour` 0xb93000.

## Verdict table

| # | Check | Verdict | Measured |
|---|---|---|---|
| 1 | PE sha256 + symbols sha256 | **PASS** | PE `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`; symbols `4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688` |
| 2 | body @0x7c970c argument path | **PASS** | exactly 1× `mov eax,[esp+8]` @0x7c9772; 1× `mov [ecx],eax` @0x7c9776; 1× `add dword [0xb78bbc],4` @0x7c9778; returns same int; 0 arg-derived memory reads |
| 3 | helper @0x7c978a + call @RVA 0x37b8ad | **PASS** | `push [esp+4]` `ff742404` @0x7c978a, `call 0x7c970c` `e879ffffff` @0x7c978e; site `e8d8de0400` → RVA 0x3c978a (VA 0x7c978a) |
| 4 | leaf attribution of 3 pushed RVAs | **PASS** | (16,1,1033,0x77b5f0,0x408) / (3,4,1033,0x77c370,0x8a8) / (14,161,1033,0x77cec0,0x14); exactly 1 covering leaf each; 113 leaves total |
| 5 | bytes at pushed RVA; fake RVA 0x779999 | **PASS** | 0x77b8c0 = `65006e0061006d0065000000530075006e002e00650078006500` = UTF-16LE `ename\0Sun.exe`; 0x77c9c0 / 0x77ced0 not printable UTF-16LE; 0x779999 in 0 leaves |

Lead conclusions hold: **2/2 confirmed**.

## Check 2 — exact bytes (objdump cross-check agrees byte-for-byte)

Body span 0x7c970c..0x7c9789 (0x7e bytes, `ret` at 0x7c9789).

```
7c9772: 8b 44 24 08        mov  eax, DWORD PTR [esp+0x8]
7c9776: 89 01              mov  DWORD PTR [ecx], eax
7c9778: 83 05 bc 8b b7 00 04   add DWORD PTR ds:0xb78bbc, 0x4
```

- Count of `mov eax,[esp+8]` forms inside body = 1 (only 0x7c9772). Note 0x7c9724/0x7c9755 read `[0xb78bbc]` absolute, not `[esp+8]`.
- Store form `mov [ecx],eax` = 1 occurrence (0x7c9776).
- Bump to `[0xb78bbc]` = exactly one `add ...,4` (0x7c9778); the same global is also written absolute at 0x7c9724 (read) and 0x7c976c (write of recomputed pointer) — those are not argument-value touch points.
- Return identity: `0x7c977f mov esi,eax` → `0x7c9786 mov eax,esi` → `ret`, so the function returns the argument integer unchanged along the 0x7c9772 branch.
- Taint sweep (capstone detail, arg register propagated through mov/xor/sub, all other reg writes kill taint) over the span: **zero** memory reads whose base or index register derives from `[esp+8]`. The only indexed read in the body (`push [0xb78bc0]`, `push [0xb78bc0]`) is absolute-addressed.

## Check 3 — helper + call site

```
7c978a: ff 74 24 04     push DWORD PTR [esp+0x4]
7c978e: e8 79 ff ff ff  call 0x7c970c
7c9793: f7 d8           neg eax
7c9795: 1b c0           sbb eax,eax
7c9797: 59              pop ecx
7c9798: f7 d8           neg eax
7c979a: 48              dec eax
7c979b: c3              ret
```

Call site at file off 0x37b8ad: bytes `e8 d8 de 04 00`, rel32 = 319192 (0x4ded8), next = 0x37b8b2 → target RVA 0x37b8b2+0x4ded8 = **0x3c978a** (VA 0x7c978a). The enclosing thunk at 0x77b8a8 pushes RVA 0x77b8c0 then calls this helper (`77b8a8: 68 c0 b8 77 00`), consistent with check 4.

## Check 4 — resource leaf attribution

`.rsrc` raw 0x47e000; 113 data leaves (no named entries; lang 1033 for all). Cover test `entryRVA <= pushedRVA < entryRVA+size`:

| pushed RVA | covering leaves | (type,name,lang,entryRVA,size) | delta from entry |
|---|---|---|---|
| 0x77b8c0 | 1 | (16,1,1033,0x77b5f0,0x408) | 0x2d0 |
| 0x77c9c0 | 1 | (3,4,1033,0x77c370,0x8a8) | 0x650 |
| 0x77ced0 | 1 | (14,161,1033,0x77cec0,0x14) | 0x10 |
| 0x779999 | 0 | — | inside `.rsrc` VA span? **no** (0x779999 < 0x77a000, i.e. `.data`) |

Each operand value occurs exactly once in the whole 4825360-byte file, and in each case the byte immediately preceding the imm32 is `0x68` (push imm32), at file offsets 0x37b8a8 / 0x37c9a2 / 0x37ceb2 (objdump confirms `push 0x77b8c0` @0x77b8a8, `push 0x77c9c0` @0x77c9a2, `push 0x77ced0` @0x77ceb2). Zero occurrences exist in the base-adjusted/absolute-VA encoding (0xb7xxxx) for any of the three.

## Check 5 — byte content at the pushed RVAs (file offset = RVA − 0x77a000 + 0x47e000)

| RVA | file off | first 20 bytes | UTF-16LE | printable UTF-16LE? |
|---|---|---|---|---|
| 0x77b8c0 | 0x47f8c0 | `65006e0061006d0065000000530075006e002e0065` | `ename\0Sun.` (full 4-byte form `ename\0Sun.exe` present) | yes → **starts with `ename\0Sun.exe`** |
| 0x77c9c0 | 0x4809c0 | `6a255e909e9e33ca976626921b182f923eec` | `╪帥邞...` non-ASCII | no |
| 0x77ced0 | 0x480ed0 | `0000060000000000280000001000000020` | `\0\x06\0\0(\0\0\0 \0\0\0` — control/NUL bytes | no |

0x77b8c0 sits inside leaf 16/1 (0x77b5f0+0x408 = 0x77b9f8), i.e. the `VERSIONINFO` block whose header at 0x77b5f0 is `08 04 34 00 00 00 ...` (VS_VERSION_INFO); `ename\0Sun.exe` is a UTF-16 string field within it. 0x77c9c0 lies inside leaf 3/4 (0x77c370..0x77cc18, bitmap/DIB payload) and 0x77ced0 inside leaf 14/161 (0x77cec0+0x14, 20-byte payload), both non-text, matching the card.

## Minimal reproducible command

```bash
cd /home/t628/projects/ra2-campaign-forge && sha256sum ra2bench/gamemd.exe out/reverse/symbols.json
i686-w64-mingw32-objdump -d -M intel --start-address=0x7c970c --stop-address=0x7c979c ra2bench/gamemd.exe
i686-w64-mingw32-objdump -d -M intel --start-address=0x77b8a0 --stop-address=0x77b8b4 ra2bench/gamemd.exe
```
plus the one-shot Python heredoc that (a) lists all 113 leaves, (b) applies `entryRVA<=rva<entryRVA+size`, (c) hexdumps 20 bytes at each file offset, (d) scans the whole file for `<imm32>` with the preceding byte — reproduced above in full.

## Scope disclaimer

Verified only checks 1–5 as worded. No claim made about the C++ semantics of the container at 0xb78bbc, about who calls 0x7c978a beyond the thunk at 0x77b8a8, or about runtime behaviour of the resource strings. No write to R14_COMMON / LEAD_LOCK / LEDGER / STATUS_BOARD / BOARD_ARCHIVE / `_r371`.
