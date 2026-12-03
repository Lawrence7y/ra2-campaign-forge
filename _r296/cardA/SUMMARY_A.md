R296 CARD A SUMMARY

Artifacts: _r296/cardA/evidence.py, _r296/cardA/result.txt, _r296/cardA/SUMMARY_A.md

Q1=H1 | S1 [0x7c946e,0x7c94bb]: backward edges=0, esi writes=5, reaching defs at 0x7c9473=1 (0x007c946f)
Q2=H1 | S3 [0x7d3374,0x7d33fb]: backward edges=1, ebx writes=2, reaching defs at 0x7d339b=1 (0x007d3383)
SELFTEST_S2=3/3 | reaching=0x007d0f60,0x007d0fee,0x007d1040
NEG_CONTROL=PASS | S1 reaching defs=1

S3 note: back edge 0x7d33e9 -> 0x7d3394 lands between def and cmp but the loop body contains no ebx write.
CHAIN_SHA256=20dc94b05f238df79b1d93a516fd007150aa951e175f73ec713f80722083b344
