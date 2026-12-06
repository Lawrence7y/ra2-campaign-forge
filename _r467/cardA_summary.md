# S467-R467-A summary (HY4-free static)

## Metadata
- EXE `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe` size 4825360 (0x49A110) SHA-256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- ImageBase 0x400000; .text VA 0x401000-0x7E038D raw 0x1000-0x3E1000; VA->off=VA-0x400000
- IAT 0x7E1278 (FF15 absolute, not rel32); memcpy 0x7D0A20; one consolidated pass, detail=True only 5 small windows; EAX trace bounded by nearest ret

## Anchors
- `ff1578127e00` exact count=5 at the five VAs; +1/+2/abs+1/abs+2/deadbeef controls all 0 or 1 hit (see evidence)

## Comparison
| call | entry | first EAX writeback | chain | memcpy | len | ret |
|---|---|---|---|---|---|---|
| 0x7C94B3 | NOT FOUND | return:EAX@0x7C94BB | return:EAX@0x7C94BB | NO | ND | 0x7c94bb |
| 0x7CF78C | 0x7CF64C | global:[0xB78B98]@0x7CF794 | global:[0xB78B98]@0x7CF794 | NO | 0x150 | 0x7cf79b |
| 0x7CFE78 | NOT FOUND | object_field:[esi++0x10]@0x7CFE80 | object_field:[esi++0x10]@0x7CFE80 | NO | ND | 0x7cfecc |
| 0x7D0FFA | 0x7D0F45 | register:edi@0x7D1000 | register:edi@0x7D1000 -> register:eax@0x7D1006 -> register:eax@0x7D1009 -> register:eax@0x7D100E -> register:edi@0x7D1053 | 0x7d0fcf,0x7d1013 | 0x138 | 0x7d107c |
| 0x7D33C9 | NOT FOUND | register:edi@0x7D33CF | register:edi@0x7D33CF -> register:eax@0x7D33F7 -> register:edi@0x7D33F9 | NO | ND | 0x7d33fc |

## Verdict
- **H2** — first EAX writebacks are mutually disjoint: global slot [0xB78B98] / object field [esi+0x10] / returned-to-caller / local edi feeding memcpy path; no single shared global or entry; only 0x7D0FFA sits in memcpy-calling function
- Distinct domains: 4; reproduce from `cardA_evidence.txt`
## Undecidable
- runtime dwBytes/return address/hHeap; dynamic wrapper identity; no data->function-pointer promotion

## Rounds
- card requested 80; self-observed 12 Bash tool calls (setup x1; import-error x1; consolidated forensic passes x6; evidence/verify reads x4); re-tool authoritative round count from scheduler may differ from self-report.
- OVERTIME=no; background processes started by this card=NONE; orphans at close=NONE (only pre-existing system services nas-hub/harness and the lead session were present).
