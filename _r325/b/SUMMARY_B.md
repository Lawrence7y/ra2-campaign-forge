# R325 Card B SUMMARY - static PE record-layout cross-check

## Q2 verdict

Q2_VERDICT = H1
The static PE layout supports H1: the four globals are four consecutive dwords at 0x87cb98, 0x87cb9c, 0x87cba0 and 0x87cba4 within one 16-byte span, with raw values 3, 7, 120 and 10 consistent with two bounds, a 12-byte stride and a separate count. Within the same R324 ret windows the decoded -4 key-clear uses [reg - 4], lea reg,[reg + reg*2] and lea reg,[reg + reg*4] implement the 12-byte stride, and key comparisons at [reg + 4] address the second dword of a 12-byte record. The four exact references per global family lie in the measured owner set. This is a static-layout conclusion; no runtime value is inferred.

## PE mapping and anchors

PE image base 0x400000; section .data VA 0x412000 raw pointer 0x412000. VA 0x87cb90 through 0x87cba7 maps to file offset 0x47cb90 through 0x47cba7. Prior claimed offset 0x47cb90 matches the computed offset; mismatch = NO, preserved as measured.

64-byte anchor at 0x47cb90:

08000000000000000300000007000000780000000a00000002000000ec9b7f0008000000c09b7f0009000000949b7f000a000000709b7f0010000000449b7f00

First six little-endian dwords: 8, 0, 3, 7, 120, 10.

Target dwords: 0x87cb98 file 0x47cb98 value 3; 0x87cb9c file 0x47cb9c value 7; 0x87cba0 file 0x47cba0 value 120; 0x87cba4 file 0x47cba4 value 10. Positive control 3,7,120,10 = PASS.
Negative-control minus-0x100 dwords are reported in result.txt only and are never substituted for target values.

## Exact-reference census and owner-set consistency

0x87cb98 total_refs = 4
0x87cb9c total_refs = 4
0x87cba0 total_refs = 2
0x87cba4 total_refs = 3
total_reference_rows = 13
All exact references lie inside the R324 five-window owner set: YES
R324 owners: 30647 0x7d482c..0x7d4974, 30649 0x7d4a10..0x7d4b91, 30650 0x7d4b92..0x7d4bce, 30674 0x7d58f0..0x7d5a2d, 30675 0x7d5a2e..0x7d5a67.

## Displacement-use evidence

Base registers established from 0x87cb98 or 0x87cb9c occur in owners 30649 and 30674. The decoded register-displacement rows with disp -4 and their bytes are enumerated in result.txt. The record-stride arithmetic uses lea reg,[reg + reg*2] followed by lea reg,[reg + reg*4], giving a 12-byte stride, and key comparisons at [reg + 4] or [reg] address the second or first dword of a 12-byte record. No direct disp +8 or +12 row was observed in the bounded owner windows; this is reported as-is.

## Controls

PE sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 match = YES
TSV sha256 = 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e match = YES
TSV row count = 1392706 match = YES
Positive reader rows 0x7d48de, 0x7d4b96, 0x7d5a32 = PASS
Fake tokens 0x87cb99, 0x87cb9d, 0x87cba1, 0x87cba3, 0x87cba5 zero refs = PASS
ALL_CONTROLS = PASS

Elapsed seconds = 9.82
Requested framework turns = 80
