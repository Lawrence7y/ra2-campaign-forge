# S473-R473-B Card B summary (recomputable)

- EXE: `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- `len=4825360`  `sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- ImageBase `0x00400000`; sections [('.text', '0x401000', '0x1000', '0x3e0000'), ('.rdata', '0x7e1000', '0x3e1000', '0x31000'), ('.data', '0x812000', '0x412000', '0x6c000'), ('.rsrc', '0xb7a000', '0x47e000', '0x19000'), ('.detour', '0xb93000', '0x497000', '0x3000')]
- Import proof: IAT `0x7E1290` = KERNEL32.dll `VirtualFree`, descriptor 1 thunk idx 112 hint `0x2BF`, raw name bytes `5669727475616c46726565` (measured, not assumed).
- Bare anchor `ff1590127e00`: count=1, VA=['0x7d02e2'].
- VirtualAlloc anchor `ff1594127e00`: count=2, VA=['0x7cfe92', '0x7cff1e'].
- Controls: neg_disp_plus1   ff1591127e00=0; neg_disp_plus2   ff1592127e00=0; neg_trunc_last_byte ff1590127e=1; neg_trunc_2_bytes  ff159012=1; neg_lastbyte_01  ff1590127e01=0; neg_deadbeef     deadbeef=0; pos_HeapFree     ff157c127e00=4
- .text sweep: 177 chunks (<=64KB), 1394120 linear insns, 68253 E8 rel32 calls; VF inbound+-0x80=0, exact=0, local=0; VA/VF same-0x80=False min_dist=964.
- Gate: rc=0 FAIL_lines=0 unpinned=NONE; C7/C11 note lines=22.
- Verdict: **H2 locally / H3 for runtime only**; no Card A cross-comparison asserted.

## Per-call-site static detail (the single VF site, VA 0x7D02E2)
- Function boundary: nearest backward `55 8b ec` prologue NOT_FOUND in 0x80 window; forward `55 8b ec` in 0x300 lands at file_off 0x7A0671 which is UNMAPPED (raw byte-pattern coincidence, not a usable VA); no prologue claimed, no window expansion.
- Args (cdecl, VirtualFree arity 3) pushed at 0x7D02D1/0x7D02DC/0x7D02E1: `push 0x4000` (dwFreeType=MEM_RELEASE), `push 0x8000` (dwSize=0x8000), `push ecx` where ecx = `[0xB78B88]<<0xF + [eax+0xC]`, eax=[0xB78B90] (lpAddress, heap-slot-derived); an earlier `push 1` at 0x7D02B6 belongs to the preceding function (separated by `leave/ret` at 0x7D02BC/BD).
- EAX after call: first touch and first write at 0x7D02EE `mov eax,[0xB78B90]` (reload of manager global, NOT return-value writeback); EAX store-to-memory NOT_FOUND in 0x80 window. State bits actually updated: `or dword [eax+8], edx` at 0x7D02FA (edx = 0x80000000 >> cl, cl=[0xB78B88]), plus `and [eax+ecx*4+0xC4],0`, `dec byte [eax+0x43]`, `and [eax+4],0xFFFFFFFE` — all through the heap-manager global `[0xB78B90]`, a different state domain from the two VirtualAlloc sites (0x7CFE92/0x7CFF1E, 964/1104 bytes away, no same-0x80 co-occurrence, zero E8 inbound/local calls near VF).
- Return address 0x7D02E8; nearest ret in window 0x7D02BD (belongs to preceding function) — the containing function's ret is beyond the 0x80 window and was not claimed.

## Gate present state (read-only, 2026-12-07)
- `check_disc.py`: rc=0, FAIL lines=0, unpinned=NONE; C7 live-checks 31 passed, none-skipped 0. C7b/C7d NOTEs still literal: `exists=0, bytes==0, none=0` of six shapes have ZERO data rows (three dead branches still NOT_FOUND as live data rows).
- C11: `C11_LANDABLE`/`C11B_PIN_GAP` = 12 ids [3,4,11,12,13,14,15,17,22,26,27,28], gap=12, col7 machine-check ok=0 fail=0 frozen-unverifiable=12 claims-none=19 → the twelve claims-none ids currently produce ZERO FAIL; 12/12 col7 literal values read from DISC_RECHECK.tsv (5 with R129 retraction wording, 7 with "only-on-creation-round" wording).
- R137 "5 FAIL" (ids 3/4/22/27/28) description is STALE: current gate shows FAIL=0; STATUS_BOARD lines 58/121/197/242 already record it as expired.

## Reproduce
```bash
cd /home/t628/projects/ra2-campaign-forge
python3 _r473/cardB_forensic.py > _r473/cardB_run_stdout.txt 2>&1
```

## Round record
- Card requested budget: 80 rounds (card self-report).
- Executor actual tool rounds: 14 Bash executions + 7 file operations (5 reconnaissance/gate-inspection, 1 script write, 3 forensic runs incl. 2 bug-fix reruns, 3 verification, 1 failed append retry, 5 edits, 1 read). First run aborted on a malformed hex control pattern; second on an unmapped-RVA format bug; third completed rc=0. Re-tool authoritative round count may differ; authoritative value not queried inside this card.
- OVERTIME: NO (all work completed well within budget; foreground command elapsed 11.92 s).
- Background processes started by this card: NONE (gate run is a foreground subprocess with timeout=180 s; no `&`/`nohup`/`disown`). Orphans at close: NONE (precise process check shows only harness/system services and the parent lead's `re-tool wait_subagents`).
- Read-only guarantee: EXE / FACT_INDEX / R14_COMMON / check_disc.py / gate constants untouched.
