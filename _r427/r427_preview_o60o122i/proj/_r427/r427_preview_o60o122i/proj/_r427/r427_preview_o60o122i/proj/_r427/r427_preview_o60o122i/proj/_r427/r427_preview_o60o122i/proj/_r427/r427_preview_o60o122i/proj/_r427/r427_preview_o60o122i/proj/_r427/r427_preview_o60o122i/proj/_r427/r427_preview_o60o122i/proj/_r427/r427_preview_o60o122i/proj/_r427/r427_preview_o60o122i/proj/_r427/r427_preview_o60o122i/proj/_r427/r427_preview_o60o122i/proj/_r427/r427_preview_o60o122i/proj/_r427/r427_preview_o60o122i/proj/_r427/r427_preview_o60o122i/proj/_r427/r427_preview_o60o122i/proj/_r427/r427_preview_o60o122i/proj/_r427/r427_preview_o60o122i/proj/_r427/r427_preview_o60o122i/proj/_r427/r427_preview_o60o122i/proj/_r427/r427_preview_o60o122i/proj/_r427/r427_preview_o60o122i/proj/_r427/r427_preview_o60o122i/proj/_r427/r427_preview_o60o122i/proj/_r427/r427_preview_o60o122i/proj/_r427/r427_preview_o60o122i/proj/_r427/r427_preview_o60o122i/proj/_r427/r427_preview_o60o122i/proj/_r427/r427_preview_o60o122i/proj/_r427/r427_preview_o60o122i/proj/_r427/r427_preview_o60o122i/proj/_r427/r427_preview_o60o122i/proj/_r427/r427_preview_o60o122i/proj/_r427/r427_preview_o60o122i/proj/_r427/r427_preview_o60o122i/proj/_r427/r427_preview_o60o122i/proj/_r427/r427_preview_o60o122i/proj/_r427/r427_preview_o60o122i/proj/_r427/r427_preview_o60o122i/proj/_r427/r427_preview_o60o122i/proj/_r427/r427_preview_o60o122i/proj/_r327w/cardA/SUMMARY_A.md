# R327W Card A summary

Verdict: **H1** (at least one strict pair survives all three static tests).

Method: one TSV stream, capstone decode of PE bytes at VA minus 0x400000, no runtime launch.

| Pair | Store | Load | Indirect | Same-slot overwrites | ret | unconditional jmp | Call target | Verdict |
|---|---|---|---|---:|---:|---:|---|---|
| 1 | 0x58e16c | 0x58e24f | 0x58e25c | 0 | 0 | 1 | yes | DEFEATED (UNCONDITIONAL_JMP at 0x58e1e6) |
| 2 | 0x58f0e8 | 0x58f231 | 0x58f23a | 0 | 0 | 1 | yes | DEFEATED (UNCONDITIONAL_JMP at 0x58f0fc) |
| 3 | 0x59aa1f | 0x59aaa2 | 0x59aaaf | 0 | 0 | 0 | yes | SURVIVES |
| 4 | 0x59aa1f | 0x59aaa2 | 0x59ac02 | 0 | 0 | 0 | yes | SURVIVES |
| 5 | 0x66a9d6 | 0x66b55e | 0x66b560 | 3 | 0 | 6 | yes | DEFEATED (SAME_SLOT_OVERWRITE at 0x66a9dc) |
| 6 | 0x66af05 | 0x66b55e | 0x66b560 | 1 | 0 | 6 | yes | DEFEATED (SAME_SLOT_OVERWRITE at 0x66af0b) |
| 7 | 0x70960d | 0x7096d7 | 0x7096e4 | 0 | 0 | 0 | yes | SURVIVES |
| 8 | 0x70960d | 0x7096d7 | 0x70975d | 0 | 0 | 0 | yes | SURVIVES |
| 9 | 0x59aa1f | 0x59aaa2 | 0x59ac02 | 0 | 0 | 0 | yes | SURVIVES |

Controls: TSV rows 1392706 expected 1392706 pass; TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e pass; PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 pass; image base 0x400000; all cited PE anchors match; fake vtable 0x7eafd exact-token hits 0; result.txt CR bytes 0, backtick bytes 0.

Pair 9 is a duplicate reported span of pair 4 and is retained as a distinct match.

Turns: requested 80; actual about 27 main-session tool calls including correction iterations.
