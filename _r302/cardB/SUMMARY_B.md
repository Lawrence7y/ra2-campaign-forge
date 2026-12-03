# R302 Card B verdict summary

tail_branch = EARLY_EXIT_GUARD
body_0x7cfe1c = NEW_DESCRIPTOR_BUILD

Tail: jcc at 0x7cfdfb bytes 7512 targets 0x7cfe0f (past the 0x7cfe08 clear);
shared epilogue 0x7cfe08..0x7cfe1b ends in ret c3 at 0x7cfe1b.
No backward jump reaches the tail; card cue 0x7cfdf7 is mid-cmp.

Body: 0x7cfe1c..0x7cfecc loads sibling count (a1948bb700 at 0x7cfe1c),
base (8b0d988bb700 at 0x7cfe5f), stores fields [esi+0x10] 0x7cfe7e,
[esi+0xc] 0x7cfe9a, [esi] 0x7cfeb7, [esi+4] 0x7cfeb9, increments count
at 0x7cfebc (ff05948bb700), returns esi at 0x7cfec8 (8bc6), rets 0x7cfecc (c3).
Scale-4 lea: 0x7cfe6c 8d0480, 0x7cfe75 8d3481.

PE verification: cited 17, matched 17, mismatched 0.
Controls: 3/3 PASS.
Report sha256: 4b251bedf6afb99b508e4005c68147244ed0c2e8f2c19fb0a8c93ff3260b255e

