# S472-R472-A cardA recomputable summary (HY4-free, static only)

- EXE: `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`, length=4825360, sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (identity_match=True).
- Import decode: independent INT/IAT arithmetic (`iat=FirstThunk+idx*4`); KERNEL32 descriptor=1, decoded entries=162.
- Slot identity: HeapSize=0x7E12A0 (idx=116, hint=0x1A3, namebytes=4865617053697a65); IsBadWritePtr=0x7E129C (idx=115, hint=0x1B8, namebytes=49734261645772697465507472); confirmed=True/True.
- Anchor scan: HeapSize hits=1; IsBadWritePtr hits=4; positive control HeapFree hits=4.
- Negative controls: HeapSize shift+1=0 shift+2=0 last01=0 deadbeef=0/0; IsBadWritePtr shift+1=0 shift+2=0 last01=0 deadbeef=0/0
- Call sites: HeapSize=0x007D10B6; IsBadWritePtr=0x007D03AD,0x007D03E6,0x007D0446,0x007DC19A; HeapCreate=0x007CF6C2; HeapFree=0x007C9428,0x007CFAAC,0x007CFEA9,0x007D034F; HeapReAlloc=0x007CFE44,0x007D104D
- .text E8 xref scan: 1150145 instructions decoded in 65536-byte chunks, 5793 distinct targets.
- Verdict: **H2**. shared_hMem_global=False, shared_writeback_domain=False, predicate_tests(HeapSize=0, IsBadWritePtr=5), same_prologue=False.
- Static undecidables: runtime handle/argument values and query/predicate results.
- Round accounting: card requests 80 rounds; executor self-report and re-tool authoritative rounds are recorded by lead; OVERTIME=NO if within requested budget; no background process started by this card; no orphan processes at close.
- Executor self-report: 11 Bash calls total (env/card confirm ×1, first forensic run ×3 fix iterations + diagnostic ×1 + patch-compile ×1 + final run ×1, evidence extraction ×1, summary read/write ×2). All foreground with `timeout 300`; no background/child process was launched by this card. At close, `ps` shows only this harness session itself and its current shell — no orphan `cardA_forensic.py` / `timeout 300 python3` process remains. Self-reported OVERTIME=NO (well within 80 rounds); re-tool authoritative count is recorded by lead.
- Full reproducible evidence: `cardA_evidence.txt`; script: `cardA_forensic.py`.

## Comparison table
order | API | IAT | anchor hits | call VAs | pre-call globals | EAX writeback | predicate test | prologue | near heap APIs
1 | HeapCreate | 0x007E1298 | 1 | 0x007CF6C2 | 0x007E1190,0x007E127C,0x007E1290,0x007E1298,0x007E1708 | 0x007CF6CA:mov dword ptr [0xb78b9c], eax | 2 | 0x007CF64C | HeapCreate(self)
2 | HeapFree | 0x007E127C | 4 | 0x007C9428,0x007CFAAC,0x007CFEA9,0x007D034F | 0x007E1278,0x007E127C,0x007E1290,0x007E1294,0x007E129C,0x007E12A4 | 0x007C948B:mov edi, eax; 0x007CFAC3:mov ecx, eax; 0x007CFEFA:mov dword ptr [ebp - 4], eax; 0x007D0366:mov ecx, eax | 2 | NF,0x007CF7E8,NF,NF | HeapFree(self),HeapReAlloc,IsBadWritePtr
3 | HeapReAlloc | 0x007E12A4 | 2 | 0x007CFE44,0x007D104D | 0x007E1278,0x007E127C,0x007E1294,0x007E12A0,0x007E12A4 | 0x007CFE55:mov dword ptr [0xb78b98], eax; 0x007D1053:mov edi, eax | 2 | NF,0x007D0F45 | HeapFree,HeapReAlloc(self),HeapSize
4 | HeapSize | 0x007E12A0 | 1 | 0x007D10B6 | 0x007E12A0,0x007E12A4,0x007E12A8,0x007E12B0 | 0x007D10BC:mov esi, eax | 0 | 0x007D0F45 | HeapReAlloc,HeapSize(self)
5 | IsBadWritePtr | 0x007E129C | 4 | 0x007D03AD,0x007D03E6,0x007D0446,0x007DC19A | 0x007E115C,0x007E11B4,0x007E127C,0x007E129C | 0x007D03FA:mov dword ptr [ebp - 0xc], eax; 0x007D03FA:mov dword ptr [ebp - 0xc], eax | 5 | 0x007D038F,0x007D038F,0x007D038F,0x007DC0F6 | HeapFree,IsBadWritePtr,IsBadWritePtr(self)
