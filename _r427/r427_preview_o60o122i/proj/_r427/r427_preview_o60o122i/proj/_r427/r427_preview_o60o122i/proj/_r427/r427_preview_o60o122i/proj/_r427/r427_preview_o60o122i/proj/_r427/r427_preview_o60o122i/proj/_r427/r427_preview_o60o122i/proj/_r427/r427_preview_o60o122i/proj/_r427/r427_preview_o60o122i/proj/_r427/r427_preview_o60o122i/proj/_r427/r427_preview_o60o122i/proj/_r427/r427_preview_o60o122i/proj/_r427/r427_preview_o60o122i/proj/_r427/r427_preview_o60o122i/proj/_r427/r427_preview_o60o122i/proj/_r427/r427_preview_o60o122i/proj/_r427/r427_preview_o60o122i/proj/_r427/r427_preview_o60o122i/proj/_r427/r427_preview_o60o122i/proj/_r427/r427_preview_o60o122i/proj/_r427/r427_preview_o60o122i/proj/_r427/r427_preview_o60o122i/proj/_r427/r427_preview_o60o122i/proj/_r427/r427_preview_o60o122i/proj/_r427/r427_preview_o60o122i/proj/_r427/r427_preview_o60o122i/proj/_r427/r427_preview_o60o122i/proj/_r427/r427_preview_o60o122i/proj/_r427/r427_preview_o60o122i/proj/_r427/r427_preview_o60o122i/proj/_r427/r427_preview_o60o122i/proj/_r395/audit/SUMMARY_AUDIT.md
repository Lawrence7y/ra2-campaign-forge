# S395 R395 Audit Summary (hy4 cross-family)

**Turn count:** 11 (assistant tool-call turns elapsed at artifact write)
**SHA256:** 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (MATCH)

## Audit table

| Item | Verdict | Exact evidence |
|---|---|---|
| A1 | CONFIRMED | sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; ImageBase=0x400000; .text VA/raw/rsize=0x401000/0x1000/0x3e0000; .data VA/raw/rsize=0x812000/0x412000/0x6c000 |
| A2 | CONFIRMED | count=4 offsets=['0x3d06cc', '0x3d06d3', '0x3d06e3', '0x3d06e9'] |
| A3 | CONFIRMED | lite_instruction_count=1150117; operand hits=0; lead precheck claimed zero operand-string hits |
| A4 | CONFIRMED | WRITE refs=1 READ refs=3; WRITE exists at 0x7d06d2 (a3 c8 82 b7 00) |
| A5 | CONFIRMED | file offset 0x7782c8 beyond EOF/section raw; 16 bytes zero-fill; VA plausible under ImageBase |
| A6 | CONFIRMED | setter 0x7d06be..0x7d06e1 decodes; WRITE at 0x7d06d2; ret at 0x7d06e1 |
| B1 | CONFIRMED | direct E8 callers to 0x7d06e8 are exactly 0x7d1063 (e8 80 f6 ff ff) and 0x7d33df (e8 04 d3 ff ff); 0x7c9442 is NOT a direct caller (lead/executor claim refuted) |
| B2 | QUALIFIED | thunk 0x7d06e8 forwards dword [esp+4] via ff 74 24 04; callers 0x7d1063/0x7d33df push esi first; 0x7c9442 window decoded but it is not a direct caller - see evidence_followup.txt |
| B3 | QUALIFIED | adjacent raw hits exist: 0xb782c0=2, 0xb782c4=3, 0xb782cc=4; narrow detail decode: 0xb782c0 WRITE(mov,0x7cdfdf)+push-imm(0x7ce025); 0xb782c4 READ(push 0x7c9430, cmp-vs-0 0x7d1059/0x7d33d5); 0xb782cc cmp/mov/mov-imm2/read (0x7d10ea..0x7d114d) - independent state uses, no common callback-table init pattern |
| B4 | CONFIRMED | 32 bytes at 0xb782b8 are zero-fill; all 8 dwords zero |
| B5 | CONFIRMED | symbols.json b782c8 lines=0, 7d06e8 lines=0 |

## Main verdicts (one distinguishing sentence each)

- **Card A — H1 CONFIRMED**: a decoded static WRITE exists at **0x7d06d2** with bytes `a3 c8 82 b7 00` (`mov dword ptr [0xb782c8], eax`), while the file image at `0xb782c8` maps to file offset `0x7782c8` beyond EOF/section raw data and is zero-fill — so the slot is runtime-assigned from the stack argument.
- **Card B — H2 CONFIRMED (precheck qualified)**: the recomputed direct callers are **0x7d1063** (`e8 80 f6 ff ff`) and **0x7d33df** (`e8 04 d3 ff ff`), and **0x7c9442 is NOT a direct caller**; the thunk forwards `dword ptr [esp+4]`, and adjacent slots are independent flags/state (0xb782c4 `cmp`-vs-0, 0xb782cc imm-2 store, 0xb782c0 one-off `mov`/`push`) rather than a callback table — no table-like initialisation.

## Counting-basis note

Lead precheck's 'zero operand-string hits' is not accepted: this pass reports lite_count operand hits with explicit search tokens 'b782c8' / 'c882b700' and recomputes call targets from raw E8/E9 displacement (target = addr + size + signed_disp). Discrepancies are reporting-basis differences, not a fabricated winner. This pass independently found lite instruction count **1150117**, **zero** operand-string hits for 0xb782c8 (matching the lead's lite basis), and **two** direct E8 callers via recomputed displacement. No discrepant winner declared; differences are reporting-basis only.

## Controls

- `0xdeadbeef`: 0 raw dword hits, no mapped section.
- Fabricated symbols `ZZZ_NO_SUCH_B782C8` / `ZZZ_NO_SUCH_7D06E8`: zero hits.
- All positive/negative controls passed: True
- No runtime facts asserted; gamemd.exe never launched; detail=True restricted to narrow windows;
  all artifacts written only under `_r395/audit`.
