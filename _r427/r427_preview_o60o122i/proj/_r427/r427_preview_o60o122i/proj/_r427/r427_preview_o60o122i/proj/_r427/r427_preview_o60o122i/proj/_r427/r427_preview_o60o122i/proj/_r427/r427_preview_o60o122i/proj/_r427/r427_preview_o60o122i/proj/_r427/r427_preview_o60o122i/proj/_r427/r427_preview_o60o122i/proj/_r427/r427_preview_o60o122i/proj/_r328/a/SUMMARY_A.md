# R328 Card A Summary

Task ID: r328_a_record_base_origin
Role: executor, family hy4, provider magpie-anthropic, model work/cn:hy4flash-free

## Verdict: H1

Both loop families obtain their decoded bounds from the same origin: the globals
at VA 0x87cb98 (PE dword 3) and 0x87cb9c (PE dword 7). The first family loads
them at 0x7d4b0f and 0x7d4b15, adds them at 0x7d4b1a, reloads them at 0x7d4b31
and 0x7d4b37, adds them at 0x7d4b3e, and reaches the writes at 0x7d4b2c and
0x7d4b46 through index ecx and base edi. The second family loads them at
0x7d5952 and 0x7d5958, adds them at 0x7d595e, reloads them at 0x7d5976 and
0x7d597c, adds them at 0x7d5983, and reaches the write at 0x7d5971 through
index edx and base edi. The per-field offset sequence lea reg reg reg2,
shl reg 2, add reg 0xc, memory operand reg plus 0x50 base minus 4 appears
before each write.

## Evidence pointers (result.txt sections)

- Section 1: TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e match, rows 1392706 match, parse failures 0; PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 match, image base 0x400000, section table with .text and .data.
- Section 2: strict ret-bounded owner windows 0x7d4a10..0x7d4b91 (138 rows, one ret at 0x7d4b91) and 0x7d58f0..0x7d5a2d (102 rows, one ret at 0x7d5a2d).
- Section 3: exact decoded rows for all required addresses.
- Section 4: complete recursive backward slice from each of the three writes to the global-load definitions, including intermediate arithmetic rows, conditional flags, call-after-definition flags, owner membership, final reaching-definition sets and global-load definitions in each slice.
- Section 5: forward decoded-linear check from every global-load pair to its relevant write, listing all row indices where the loaded register or a derived register is written again before the write.
- Section 6: PE anchor bytes and file offsets for the four global-load rows in .text, and dwords 3 and 7 at VA 0x87cb98 and 0x87cb9c in .data, with section mapping.
- Section 7: controls all pass, including expected positive bytes, fake addresses absent, negative tokens with zero exact operand-token hits.
- Section 8: verdict H1.

## Scope

This is a decoded static-origin statement only. It is not a runtime execution-order
claim, not an object-identity claim, and not a gate or FACT_INDEX edit.
