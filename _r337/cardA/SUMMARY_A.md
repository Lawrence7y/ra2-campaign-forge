R337 CARD A SUMMARY

VERDICT: H2
Question: which instruction writes 0xb78b94, and what are the exact uses of record +0xc and +0x10?

Counts
  TSV physical lines: 1392706 (expected 1392706, match=True)
  Parse failures: 0
  Total decoded references to 0xb78b94: 16
  Decoded writers to 0xb78b94: 4 at 0x7cf7a3,0x7cfae1,0x7cfebc,0x7d0381
  Direct mov [0xb78b94],reg writers (a3948bb700): decoded=0 raw=0
  All writers are read-modify-write forms: and [0xb78b94],0 at 0x7cf7a3; dec [0xb78b94] at 0x7cfae1 and 0x7d0381; inc [0xb78b94] at 0x7cfebc
  No unique whole-corpus writer exists; the card H1 anchor a3948bb700 appears zero times in the PE

Writer body bounds
  0x7cf7a3:[0x7cf79b,0x7cf7bc,6 rows]; 0x7cfae1:[0x7cf7e7,0x7cfb12,263 rows]; 0x7cfebc:[0x7cfe1b,0x7cfecc,52 rows]; 0x7d0381:[0x7d02bd,0x7d038e,52 rows]
  All writer bodies are ret-bounded; three of the four contain references to 0xb78b98 or 0xb78b9c, and the 0x7cf7a3 reset body is a short bounded six-row body. There are four writers, not one.

Record field argument mapping
  esi = [0xb78b98] + 0xc at 0x7cf70c; stride add esi,0x14 at 0x7cf735
  [esi] = record +0xc: pushed as arg1 to the two call edi sites at 0x7cf71b and 0x7cf726
  [esi+4] = record +0x10: pushed as arg3 to call ebp at 0x7cf733, i.e. HeapFree-style (hHeap=[0xb78b9c], dwFlags=0, lpMem=+0x10) if ebp is HeapFree
  The final call ebp at 0x7cf751 pushes only globals: arg1=[0xb78b9c], arg2=0, arg3=[0xb78b98]; no record field is pushed there
  Therefore +0xc and +0x10 are not consecutive arguments of one call, and the premise of H1 fails

PE anchors
  raw a3948bb700 count=0 (expected exactly once under H1)
  raw a3988bb700 count=2
  raw a39c8bb700 count=1
  raw 8d700c count=1
  raw 83c614 count=11
  raw ff5518 count=18; the observed call ebp at 0x7cf751 uses equivalent bytes ffd5 with raw count=616
  IAT targets: 0x7e127c=KERNEL32.dll!HeapFree; 0x7e1290=KERNEL32.dll!VirtualFree; 0x7e1190=KERNEL32.dll!HeapDestroy; 0x7e1298=KERNEL32.dll!HeapCreate

Controls
  TSV sha256 match: True
  PE sha256 match: True
  Row count match: True
  Parse failures zero: True
  Fake address 0x7cf73a decoded rows: 0 (absent=True)
  Each decoded anchor row unique: a3948bb700=0 a3988bb700=2 a39c8bb700=1
  Writer body bounds consistent: all ret-bounded=True all touch 0xb78b98/0xb78b9c=False

Scope: static writer set and decoded argument mapping only. No runtime execution-order claim, no object type inference, no global state beyond observed references.
Turns: requested 80; actual executor turns used for this task: 3 (recon, full reference scan, script write+run; verification read pending)
