# R323AC Card B Summary

Requested budget: 80 turns. Evidence was delivered in 7 assistant turns including this summary turn. Turn count source: local assistant turn count, not a harness field.

## Verdict

H2.

The writer block containing 0x66d547 mov esi,ecx does dominate all three tail-access blocks 0x66fe06, 0x66fe0c and 0x66fe26 in the decoded CFG: every tail block has exactly one incoming edge, and the writer block is in each tail block dominator set. However, H1 is refuted because 0x66d547 is not the only write to esi in the strict ret-bounded body. Two later esi writes exist: 0x671e41 add esi,0x1800 and 0x671e86 pop esi. Under the card hypotheses, the existence of another esi write selects H2 even though the dominance half of H1 holds.

This is a static CFG dominance statement, not a dynamic execution-order claim.

## Exact counts and boundaries

- Corpus rows streamed: 1392706, expected 1392706, match true.
- Strict body rows inclusive 0x66d527..0x671e8b: 5069. Duplicate body addresses: 0.
- Boundary rows: 0x66d527 c20400 ret 4 at tsv_index 868657; 0x671e8b c20400 ret 4 at tsv_index 873725.
- Row indices: 0x66d547 at 868673; 0x66fe06 at 871517; 0x66fe0c at 871518; 0x66fe26 at 871526.
- Entry used for CFG: 0x66d52a, because the requested lower boundary row is a ret.
- CFG blocks 1012, edges 1166, reachable blocks 1012, exit edges 1.
- Writer block: index 0, start 0x66d52a, end 0x66d54c, reachable true.
- Tail 0x66fe06 and 0x66fe0c share block 661, start 0x66fe00, end 0x66fe21, reachable true. Incoming edges total 1, from block 660 start 0x66fde7, writer dominates predecessor true. Dominator set size 282, writer in set true.
- Tail 0x66fe26 is block 662, start 0x66fe26, end 0x66fe41, reachable true. Incoming edges total 1, from block 661 start 0x66fe00, writer dominates predecessor true. Dominator set size 283, writer in set true.
- all_three_tail_blocks_dominated_by_writer true.
- Direct calls with target inside body: 0.
- Indirect call or jmp rows in body: 0; indirect jmp count 0; unresolved indirect bypass possible: NO.
- esi write rows in body count 3: 0x66d547 mov esi,ecx; 0x671e41 add esi,0x1800; 0x671e86 pop esi.
- Other first-operand esi rows count 1: 0x66d542 push esi.
- esi mention rows total 768. Mnemonic counts: add 1, fild 4, fld 25, fst 2, fstp 92, lea 99, mov 542, movsx 1, pop 1, push 1.
- Implicit esi writer candidates: 0.

## PE anchors

Image base 0x400000. All anchors are RVA equal file offset because the inspected DLL-style image maps these RVAs to identical offsets.

- 0x66d547: rva 0x26d547, file offset 0x26d547, dword0 0x8b50f18b, first 64 bytes 8bf1508bcfe8bf92ebff85c00f95c084c00f84304900008b159c0c7f008d4c245068800000005168649f88006858cf8300528bcfe890b4ebff85c00f84810000, TSV prefix 8bf1 match true.
- 0x66fe06: rva 0x26fe06, file offset 0x26fe06, dword0 0x13ec8e8b, first 64 bytes 8b8eec1300008b96e8130000a19c0c7f0051526874c58300508bcfe8aa85ebffdd9ee81300008a8ef11700008b159c0c7f00516860c58300528bcfe8aa97ebff, TSV prefix 8b8eec130000 match true.
- 0x66fe0c: rva 0x26fe0c, file offset 0x26fe0c, dword0 0x13e8968b, first 64 bytes 8b96e8130000a19c0c7f0051526874c58300508bcfe8aa85ebffdd9ee81300008a8ef11700008b159c0c7f00516860c58300528bcfe8aa97ebff8886f1170000, TSV prefix 8b96e8130000 match true.
- 0x66fe26: rva 0x26fe26, file offset 0x26fe26, dword0 0x13e89edd, first 64 bytes dd9ee81300008a8ef11700008b159c0c7f00516860c58300528bcfe8aa97ebff8886f11700008a86f21700008b0d9c0c7f00506850c58300518bcfe88a97ebff, TSV prefix dd9ee8130000 match true.

## Controls

Positive controls:

- P1 exact 0x66d547 bytes 8bf1: PASS.
- P2 literal card claim that 0x66fe06 reads [esi+0x13e8]: FAIL. The decoded and PE-confirmed row reads [esi+0x13ec]. This does not change the esi-tail dominance result.
- P2b exact-row check that 0x66fe06 reads [esi+0x13ec]: PASS.
- P3 exact 0x66fe26 writes [esi+0x13e8]: PASS.

Negative controls:

- 0x66d548 exact rows 0: PASS.
- 0x66fe07 exact rows 0: PASS.
- 0x66fe27 exact rows 0: PASS.

Hash and LF controls:

- corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, expected match true.
- corpus row count 1392706, expected match true.
- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, expected match true.
- result.txt sha256 83f5719e8c5626adafff834d790582b7a8b477aeb1cb92baed0b0bdfd8ea62c5 at final verification.
- evidence.py, result.txt and SUMMARY_B.md use LF only, zero CR bytes and zero backtick bytes.
