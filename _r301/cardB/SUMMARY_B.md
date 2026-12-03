# R301 Card B Summary

Script: _r301/cardB/evidence.py (sha256: 930d4a2f7922c4600b838434b532af78b777c4bca648ad4549b17d302e132d40)
Report: _r301/cardB/result.txt (sha256: d69e044e65a5d92ff784572ccf58aefa01a7de90d26e3e8e01a68775efaeb9fc)

## Verdict: H1 SUPPORTED (paired cursor in the walk bodies)

Grounded cited addresses:
- 0x7cf77f initializer: push 0x140 allocation; 0x7cf78c HeapAlloc returns base in eax; 0x7cf794 stores base to [0xb78b98]; 0x7cf79c/0x7cf7a3 clear [0xb78b90]/[0xb78b94]; 0x7cf7ac stores eax (the base pointer, NOT 1) to [0xb78b8c].
- 0x7cfaf8 removal body: store [0xb78b8c]=ecx (base from [0xb78b98]); 0x7cfb03 store [0xb78b90]=eax (adjusted cursor) -- paired read-modify-write of both globals.
- 0x7cfb63 dispatcher: load [0xb78b8c] into eax as the walk cursor; 0x7cfb6a cmp against base+idx*0x14 bound; 0x7cfb71 and 0x7cfb74 read [ebx+4] and [ebx] handles; 0x7cfb7f add ebx,0x14; 0x7cfc08 store [0xb78b8c]=ebx; 0x7cfe08 clears [0xb78b90] in the same body.
- 0x7cf6ed cleanup: NoUse of the two candidate globals; walks the same table via sibling globals [0xb78b94] count and [0xb78b98] base with base+idx*0x14 and [esi+0xc]/[esi+4], ending in HeapFree at 0x7cf751 and HeapDestroy at 0x7cf759.

H2 (0xb78b8c is scratch-only, never consumed by the walk) is refuted: the dispatcher reads it back at 0x7cfb63 and uses it as the live walk cursor, bounded by base+count*0x14. Cleanup and initializer touch the same table through sibling fields, not the two candidate cursors directly.

Controls and cross-check:
cited_total=184 matched=184 mismatched=0
mismatch_list=none
capacity: count=16 (0x10) * 0x14 = 0x140 ; initializer allocation = 0x140 ; equality=PASS
positive_control: 0x7cfabd lea=True ; 0x7cfac0 shl=True ; 0x7cfae1 dec=True ; 0x7cfae7 cmp=[True] -> PASS
negative_control: synthetic 0xb78b8d exact TSV absolute refs=0 -> PASS
control_total: 2/2 PASS
