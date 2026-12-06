# S387 R387 Card A - SUMMARY

- Binary `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` match `True`; card sha `8565235b7fa32dd21bffa60f876b39af893bf80a71a699fe8a03964d5e3723f5`.
- Role executor/hy4/magpie-anthropic `work/cn:hy4flash-free`.
- Requested turns 80; **actual harness turns 19**.

## Verdict

**H1 CONFIRMED.** The 0x7d3186 loop is a complete fixed-bound initialization: esi is captured as the table base, every iteration adds exactly 0x24, the exit compares against that base plus 0x480, and the same body writes 0x20 (=0x480/0x24) to 0xb78b80, proving exactly 32 records of 0x24 bytes over 0x480 bytes.

- H2 REJECTED: 0x480/0x24 are same-loop bound/step; esi has one body write.
- H3 REJECTED: bounded decode reaches back-edge 0x7d31bc -> 0x7d319c and exit 0x7d31be.

Key evidence: all 6 byte16 controls match; dword counts 38/21; 0x480/0x24=32 rem0; 0x480/4=288; sentinel 0x20 at 0x7d318c; cmp at 0x7d9453 immediate 0xb78b80; scale-4 lea at 0x7d947c; symbols/negative controls clean.

## Invariants

- `INV-01` **PASS** - gamemd.exe sha256 matches card
- `INV-02` **PASS** - ImageBase 0x400000 and .text/.rdata/.data VA+raw map match card
- `INV-03` **PASS** - all six positive control byte16 sequences match raw bytes
- `INV-04` **PASS** - 0x7d3186 decode reaches exit 0x7d31be and back-edge jmp 0x7d31bc->0x7d319c
- `INV-05` **PASS** - sole induction write in loop body is add esi,0x24
- `INV-06` **PASS** - bound is table base [0xb78a80] + 0x480
- `INV-07` **PASS** - sentinel mov [0xb78b80],0x20 present at 0x7d318c
- `INV-08` **PASS** - 0x480/0x24=32 rem 0 and 0x480/4=288
- `INV-09` **PASS** - ebx xor 0x7d93b1 / inc 0x7d9452 / cmp ebp,0xb78b80 byte-verified
- `INV-10` **PASS** - scale-4 lea at 0x7d947c with inner stride 0x24 and back-edge 0x7d94a5->0x7d948b
- `INV-11` **PASS** - raw dword census counts 0xb78a80=38 and 0xb78b80=21
- `INV-12` **PASS** - every raw scan hit detail-verified
- `INV-13` **PASS** - symbols.json zero exact-address or fabricated-name hits
- `INV-14` **PASS** - negative controls reject +0x10000/0xdeadbeef/BSS-only
- `INV-15` **PASS** - no runtime iteration counts, values or slot contents asserted
- `INV-16` **PASS** - no fabricated symbol name asserted

**all_invariants_pass=True**

Outputs: `_r387/carda/result.json`, `_r387/carda/evidence.txt`, `_r387/carda/SUMMARY_A.md`.

No runtime facts asserted.
