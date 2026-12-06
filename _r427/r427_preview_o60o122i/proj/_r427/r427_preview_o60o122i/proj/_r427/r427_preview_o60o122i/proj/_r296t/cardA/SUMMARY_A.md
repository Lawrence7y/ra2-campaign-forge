# S296T Card A Summary

## Verdict

H2: at least one static path reaches both writes. The two mov dword ptr [esp + 0x44], 0x7e2198 rows at 0x5ff593 and 0x5ff715 are not mutually exclusive.

Distinguishing observation from the emitted result: static_path_reaches_both_writes=True and predecessor_write1_0x005ff590_reaches_write2=True. The predecessor of the first write at 0x5ff590 can reach the second write. This is consistent with the branch census: 15 conditional and 2 unconditional jmp rows in the interval, 0 branch target equal to either write address, and the jump at 0x5ff5a4 targeting 0x5ff444 between the writes and 0x5ff721 targeting 0x5ff5b8 after the second write.

No runtime landing point, object identity or allocation result is inferred.

## Exact counts

- Interval 0x5ff413 through 0x5ff7f6 inclusive: 292 TSV rows.
- Writes: exactly 2 at 0x5ff593 and 0x5ff715.
- ret rows: 2 total, one leading ret at 0x5ff413 and one final ret at 0x5ff7f6. The card's positive control is represented as control_exactly_one_final_ret=True with the leading ret separately reported.
- Conditional jumps: 15. Unconditional jmp: 2.
- Target classes, all 17 branches: before-first-write 8, between-writes 5, at-or-after-second-write 4, outside-function 0.
- Target classes, conditional only: before-first-write 7, between-writes 4, at-or-after-second-write 4.
- Exact branch targets equal to either write: 0.
- Whole TSV rows whose operands contain 5ff593 or 5ff715: 0 (direct_call 0, direct_jmp 0, other 0).
- Mnemonic counts in interval: add 8, and 2, call 24, cmp 15, fild 1, fmul 1, inc 4, je 3, jg 2, jl 4, jle 2, jmp 2, jne 4, lea 24, mov 107, nop 12, or 2, pop 4, push 47, ret 2, shl 5, shr 3, sub 6, xor 8.
- CFG nodes 0x5ff420 to 0x5ff7f3: 290 nodes, 278 reachable from 0x5ff420.

## PE anchors and controls

- 0x5ff593: TSV bytes c744244498217e00, operands dword ptr [esp + 0x44], 0x7e2198. PE offset 0x1ff593, 16 bytes c744244498217e003d81000000894424.
- 0x5ff715: TSV bytes c744244498217e00, operands dword ptr [esp + 0x44], 0x7e2198. PE offset 0x1ff715, 16 bytes c744244498217e00897424140f8f91fe.
- 0x5ff594 negative control: PE bytes 44244498217e003d8100000089442414, different from aligned bytes.
- 0x5ff716 negative control: PE bytes 44244498217e00897424140f8f91feff, different from aligned bytes.
- All exact-byte, exact-operand, write-row, final-ret, address+1 difference and outside-target controls pass as emitted in result.txt.

## Hashes

- TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, rows 1392706.
- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
- result.txt sha256: 926f54aede0f6b63e0ee2ab970372a50a4dd9ff1254d2d3c88e57555ba3379de.
- result.txt lines: 423, CR 0, backticks 0.
- Self-hash excluding the final hash line: 772b7d7d9f78c855f66cbe880cdfbc80697aac0ebded0334b9ab0ac44db24c36.

## Turn count

Requested 80 turns. Actual assistant turns used: 29.
