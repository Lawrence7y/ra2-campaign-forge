# R366 Card B report

## VERDICT

**H1**

## Reason

All 24 thunks load distinct global ecx bases and are referenced as push-immediate arguments; all 24 have byte-exact push-address call sites, and the helper 007c978a is called 51 times across the caller windows in the common sequence push <thunk>; call 007c978a; pop ecx; ret. Multiple distinct bases feeding one shared helper with a common calling pattern supports H1 (shared virtual-dispatch helper). No direct E8/FF2 call to any thunk exists, so H2's per-object-wrapper requirement of unique caller contexts is not met; H3 is rejected because callers are located byte-exactly.

## Exact observed numbers

- gamemd.exe sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (size 4825360)
- capstone 5.0.7 / pefile 2024.8.26
- .text VA `00401000`..`007e1000`, file offset `00001000`
- scan: 67 windows x 65536 bytes (step 61440), 1052737 decoded lite instructions
- exact refs to `007b46f0`: **792** = call 766 + jmp 25 + push 1 (sum ok: True)
- fake controls: `a5dee355` = 0 hits, `deadbeef` = 0 hits
- thin thunks found: **24**; distinct global ecx bases: 24; exact call sites total: 24; FF/2 exact-target hits: 0
- classification counts: {'unique': 24}
- shared helper call targets (push <thunk>; call X): {'007c978a': 51, '007c8b3d': 3}
- common cross-base caller signatures: 5
- all bool self tests pass: True

## Artifact paths

- `/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r366/cardB/verify_thunk_callers.py`
- `/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r366/cardB/evidence.txt`
- `/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r366/cardB/thunk_callers.json`
- `/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r366/cardB/report.md`

## Turns used

Actual turns used: 24
