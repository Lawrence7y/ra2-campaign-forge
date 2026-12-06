# S345 R345 Card B Summary

Verdict: H2

Reason: static E8 callers exist for two of the four 0xb78b90 writer bodies, but no bounded caller body writes any watched global (0xb78b88, 0xb78b90, 0xb78b98). The reset path must be distinguished by callee state or runtime control flow. Scope is static only: no runtime execution-order claim, no dynamic inference and no object identity claim.

## Exact caller list

All six whole-corpus direct callers are E8; E9 caller count is zero for every target.

- Target 0x7cf7e8 (body 0x7cf7e8..0x7cfb12), 3 callers:
  - 0x7c9406, e8dd630000, signed rel32 25565
  - 0x7d0fd8, e80be8ffff, signed rel32 -6133
  - 0x7d101c, e8c7e7ffff, signed rel32 -6201
- Target 0x7cfb13 (body 0x7cfb13..0x7cfe1b), 3 callers:
  - 0x7c9484, e88a660000, signed rel32 26250
  - 0x7d0fb6, e858ebffff, signed rel32 -5288
  - 0x7d33ab, e863c7ffff, signed rel32 -14493
- Target 0x7cf79c: caller count 0.
- Target 0x7d02be: caller count 0.

Distinct caller bodies and watched-global writes:

- Caller 0x7c9406, body start 0x7c93e8, following ret 0x7c9416, 20 instructions, preceding ret 0x7c93e5, watched writes NONE.
- Caller 0x7c9484, body start 0x7c946e, following ret 0x7c94bb, 30 instructions, preceding ret 0x7c946d, watched writes NONE.
- Callers 0x7d0fb6, 0x7d0fd8 and 0x7d101c, shared body start 0x7d0f45, following ret 0x7d107c, 125 instructions, preceding ret 0x7d0f44, watched writes NONE.
- Caller 0x7d33ab, body start 0x7d3374, following ret 0x7d33fc, 54 instructions, preceding ret 0x7d3373, watched writes NONE.

Every caller has 10 preceding and 10 following rows in result.txt. All caller bodies have WATCHED_REFS_IN_BODY count 0 and WATCHED_WRITES globals NONE.

## Pointer counts

Full PE dword pointer scan over all section raw data:

- 0x7cf79c: 0
- 0x7cf7e8: 0
- 0x7cfb13: 0
- 0x7d02be: 0

TSV operand references to entry addresses:

- 0x7cf79c: 1 (jne at 0x7cf799)
- 0x7cf7e8: 3 (the three call rows above)
- 0x7cfb13: 3 (the three call rows above)
- 0x7d02be: 0

TSV lea loads of each entry address: 0 for all four entries.

## PE anchors

All 8 PE 16-byte windows (4 entries and 4 write sites) were read from section .text and matched the TSV bytes at the same address.

- 0x7cf79c entry and write site: file offset 0x3cf79c, bytes 8325908bb700008325948bb700006a01
- 0x7cf7e8 entry: file offset 0x3cf7e8, bytes 558bec83ec148b550c8b4d0853568b41
- 0x7cfb03 write site for body 0x7cf7e8: file offset 0x3cfb03, bytes a3908bb7008935888bb7005f5e5bc9c3
- 0x7cfb13 entry: file offset 0x3cfb13, bytes 558bec83ec14a1948bb7008b15988bb7
- 0x7cfe08 write site for body 0x7cfb13: file offset 0x3cfe08, bytes 8325908bb700008b4dfc89088d42045f
- 0x7d02be entry: file offset 0x3d02be, bytes a1908bb70085c00f84c30000008b0d88
- 0x7d0387 write site for body 0x7d02be: file offset 0x3d0387, bytes 8325908bb70000c3558bec81ec3c0100

## Controls

Positive controls:

- TSV hash actual 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, expected match True.
- PE hash actual 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, expected match True.
- Physical lines 1392706, parsed rows 1392706, expected 1392706, parse failures 0, CR count 0.
- PE windows matching TSV bytes 8/8.
- Every target has explicit caller_count and pointer_count fields.
- All 42 watched-global reference rows have a nonempty classification.
- Ret boundaries recoverable for all 6 callers.

Negative controls:

- Fake E8/E9 target counts for 0x7cf79d, 0x7cf7e9, 0x7cfb14 and 0x7d02bf are all zero.
- Fake raw dword pointer counts for 0x7cf79d, 0x7cf7e9, 0x7cfb14 and 0x7d02bf are all zero.
- Note: 0x7cf7e9 and 0x7cfb14 are genuine TSV instruction addresses (the mov ebp, esp at entry+1), but no E8 or E9 row targets them.

## Hashes

- TSV: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 physical lines.
- PE: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000.

## Turn count

Requested: 80 turns. Actual: 18 turns including environment inspection, script authoring, debugging, evidence execution and artifact verification.
