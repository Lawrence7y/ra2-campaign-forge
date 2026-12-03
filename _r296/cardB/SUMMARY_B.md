# R296 Card B summary: write lifecycle of 0xb78b8c / 0xb78b90

Role: exec, family hy4. Task: static reverse engineering only; gamemd.exe was not launched. Requested budget 80 turns; actual work completed in about 8 tool rounds (no separate turn counter was instrumented).

## Verdict: H1

H1 is supported. The writes to both globals form bounded initialization and teardown cycles, and the key writes are attached to the same ret-delimited intervals as the reads and compares. H2 is refuted.

Distinguishing interval assignment:

- Interval 0x7cf79c-0x7cf7bc (ret at 0x7cf7bc): 0x7cf79c clears 0xb78b90, 0x7cf7ac writes the start cursor 0xb78b8c. This is a self-contained init pair ending at a ret.
- Interval 0x7cf7e8-0x7cfb12 (ret at 0x7cfb12): 0x7cfae7 compares eax with 0xb78b90, 0x7cfaf8 writes the start cursor 0xb78b8c, 0x7cfb03 writes 0xb78b90. Compare, start-cursor write and bound write share one interval.
- Interval 0x7cfb13-0x7cfe1b (ret at 0x7cfe1b): 0x7cfb63 reads 0xb78b8c as the start cursor, 0x7cfc08 writes 0xb78b8c, 0x7cfdf5 compares ebx with 0xb78b90 as the exit bound, and 0x7cfe08 clears 0xb78b90. The read, the compare and both lifecycle writes are all in this single interval.

Therefore no lifecycle write fails interval assignment. The specific H1 claims hold: 0x7cfaf8 writes the start cursor; 0x7cfc08 writes back the cursor; 0x7cfe08 clears the boundary; each is inside one ret-delimited interval.

Byte encodings also distinguish the writes from the reads: the writes at 0x7cf7ac and the read at 0x7cfb63 use the absolute a3/a1 forms, while 0x7cfaf8 uses 89 0d, 0x7cfc08 uses 89 1d, and 0x7cfe08 uses 83 25 with an immediate zero. All carry the exact disp32 operand 0x8b b7 00 00, matching the corpus operands.

No runtime identity, no dynamic inference, no guessed numbers are used in this verdict.

## Full reference table (exact operand census)

Corpus: 25 exact references total (4 to 0xb78b8c, 21 to 0xb78b90). Interval is ret-delimited as start-end (end is the ret address).

Global 0xb78b8c (4 refs):

- 0x7cf7ac, mov, write, dword ptr [0xb78b8c], eax, interval 0x7cf79c-0x7cf7bc
- 0x7cfaf8, mov, write, dword ptr [0xb78b8c], ecx, interval 0x7cf7e8-0x7cfb12
- 0x7cfb63, mov, read, eax, dword ptr [0xb78b8c], interval 0x7cfb13-0x7cfe1b
- 0x7cfc08, mov, write, dword ptr [0xb78b8c], ebx, interval 0x7cfb13-0x7cfe1b

Global 0xb78b90 (21 refs):

- 0x7cf79c, and, write (clear), dword ptr [0xb78b90], 0, interval 0x7cf79c-0x7cf7bc
- 0x7cfa14, mov, read, eax, dword ptr [0xb78b90], interval 0x7cf7e8-0x7cfb12
- 0x7cfa47, mov, read, eax, dword ptr [0xb78b90], interval 0x7cf7e8-0x7cfb12
- 0x7cfa56, mov, read, eax, dword ptr [0xb78b90], interval 0x7cf7e8-0x7cfb12
- 0x7cfa6c, mov, read, eax, dword ptr [0xb78b90], interval 0x7cf7e8-0x7cfb12
- 0x7cfa77, mov, read, eax, dword ptr [0xb78b90], interval 0x7cf7e8-0x7cfb12
- 0x7cfa89, mov, read, eax, dword ptr [0xb78b90], interval 0x7cf7e8-0x7cfb12
- 0x7cfa9c, mov, read, eax, dword ptr [0xb78b90], interval 0x7cf7e8-0x7cfb12
- 0x7cfac5, mov, read, eax, dword ptr [0xb78b90], interval 0x7cf7e8-0x7cfb12
- 0x7cfae7, cmp, compare, eax, dword ptr [0xb78b90], interval 0x7cf7e8-0x7cfb12
- 0x7cfb03, mov, write, dword ptr [0xb78b90], eax, interval 0x7cf7e8-0x7cfb12
- 0x7cfdf5, cmp, compare, ebx, dword ptr [0xb78b90], interval 0x7cfb13-0x7cfe1b
- 0x7cfe08, and, write (clear), dword ptr [0xb78b90], 0, interval 0x7cfb13-0x7cfe1b
- 0x7d02be, mov, read, eax, dword ptr [0xb78b90], interval 0x7d02be-0x7d038e
- 0x7d02ee, mov, read, eax, dword ptr [0xb78b90], interval 0x7d02be-0x7d038e
- 0x7d02fd, mov, read, eax, dword ptr [0xb78b90], interval 0x7d02be-0x7d038e
- 0x7d0313, mov, read, eax, dword ptr [0xb78b90], interval 0x7d02be-0x7d038e
- 0x7d031e, mov, read, eax, dword ptr [0xb78b90], interval 0x7d02be-0x7d038e
- 0x7d0330, mov, read, eax, dword ptr [0xb78b90], interval 0x7d02be-0x7d038e
- 0x7d0368, mov, read, eax, dword ptr [0xb78b90], interval 0x7d02be-0x7d038e
- 0x7d0387, and, write (clear), dword ptr [0xb78b90], 0, interval 0x7d02be-0x7d038e

Six target addresses (card list):

- 0x7cf7ac: write 0xb78b8c, interval 0x7cf79c-0x7cf7bc
- 0x7cf7bc: ret boundary closing that interval; not an operand reference
- 0x7cfaf8: write 0xb78b8c, interval 0x7cf7e8-0x7cfb12
- 0x7cfb63: read 0xb78b8c, interval 0x7cfb13-0x7cfe1b
- 0x7cfc08: write 0xb78b8c, interval 0x7cfb13-0x7cfe1b
- 0x7cfe08: clear 0xb78b90, interval 0x7cfb13-0x7cfe1b

Ten-row local windows for all six addresses are in result.txt (WINDOW / WINDOWROW lines).

## PE anchors (16-byte windows, file offset = VA minus ImageBase)

- 0x7cf7ac, file 0x3cf7ac: a38c8bb700c705848bb7001000000058
- 0x7cf7bc, file 0x3cf7bc: c3a1948bb7008d0c80a1988bb7008d0c
- 0x7cfae7, file 0x3cfae7: 3b05908bb700760383e8148b0d988bb7
- 0x7cfaf8, file 0x3cfaf8: 890d8c8bb700eb038b4508a3908bb700
- 0x7cfb63, file 0x3cfb63: a18c8bb7008bd83bdf895d0873198b4b
- 0x7cfc08, file 0x3cfc08: 891d8c8bb7008b43108b1083faff8955
- 0x7cfdf5, file 0x3cfdf5: 3b1d908bb70075128b4dfc3b0d888bb7
- 0x7cfe08, file 0x3cfe08: 8325908bb700008b4dfc89088d42045f

Checks:

- TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (matches expected)
- TSV rows: 1392706 (matches expected)
- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (matches expected)
- ImageBase: 0x400000 (matches expected)
- Negative control 0xb78b8d exact operand hits: 0 (matches expected)
- Card positive control at 0x7cf7ac (a38c8bb700): matches
- Card positive control at 0x7cfb63 (a18c8bb700): matches
- Card positive control at 0x7cfaf8 (a38c8bb700): does not match; actual is 890d8c8bb700
- Card positive control at 0x7cfc08 (a38c8bb700): does not match; actual is 891d8c8bb700
- Card positive control at 0x7cfe08 (a3908bb700): does not match; actual is 8325908bb70000

Discrepancy note: three of the five card-stated positive-control encodings are incorrect. They assume the a3 store form at 0x7cfaf8, 0x7cfc08 and 0x7cfe08, but the corpus operands (mov with a memory destination, and) and the PE bytes agree on modrm store 89 0d / 89 1d and the and-immediate 83 25. The disp32 operand is 8c 8b b7 00 / 90 8b b7 00 in every case, so the exact-global attribution is still confirmed; only the card's assumed opcode prefix is wrong. This is reported rather than silently fitted.

- result.txt sha256: 733be2f658ce35eb8a3ddb9c2df1007a37801eb0bdb4d243c4e7a4c09c1e8961
- result.txt: 9231 bytes, 148 lines, 0 CR, 0 backticks
- Transcript sha256 (internal chain printed in result.txt): b87daa62e743d94b1ed57d53768554b52a450f37365bf94067290cbe55e08afc

## Files

- _r296/cardB/evidence.py
- _r296/cardB/result.txt
- _r296/cardB/SUMMARY_B.md
