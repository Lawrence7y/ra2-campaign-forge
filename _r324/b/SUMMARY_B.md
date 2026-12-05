# R324 Card B SUMMARY - exact global-reference owners

## Verdict

H2. No strict ret-bounded owner writes the count at 0x87cba4, and no decoded store writes an immediate or register into 0x87cba4. The count global is read by three distinct strict owners (3 reads, 0 writes, 3 distinct owners), so the 12-byte record facility has no unique counted owner. Base pointers for 0x87cb98 / 0x87cb9c are established by two strict owners (30649 at 0x7d4a10..0x7d4b91 and 30674 at 0x7d58f0..0x7d5a2d). H3 is rejected because all 13 references are exact bracketed decoded operands with classes read/address-only and are attributable to strict decoded-address windows.

Strict-owner attribution is a decoded-address-window statement (nearest preceding decoded ret and nearest following decoded ret; owner_start = instruction after the preceding ret; owner includes rows through and including the following ret). It is not proof of a real compiler function boundary and makes no runtime claim.

## Exact counts (per address)

addr        total_refs  distinct_owners  reads  writes  address_only
0x87cb98    4           2                4      0       0
0x87cb9c    4           2                4      0       0
0x87cba0    2           1                2      0       0
0x87cba4    3           3                3      0       0

Total reference rows = 13. Distinct owner ids across all targets = 5.

## Owner attributions

owner 30647: start 0x7d482c, end 0x7d4974, 105 rows.
  REF#1 0x7d4892 push dword ptr [0x87cba0] -> read (0x87cba0)
  REF#2 0x7d48a9 push dword ptr [0x87cba0] -> read (0x87cba0)
  REF#3 0x7d48de mov ecx, dword ptr [0x87cba4] -> read (0x87cba4)
  This is the prior-evidence owner labeled 0x7d482c; its refs sit 0x100 below the card's stated rows.

owner 30649: start 0x7d4a10, end 0x7d4b91, 138 rows.
  REF#4 0x7d4b0f mov ecx, dword ptr [0x87cb98] -> read
  REF#5 0x7d4b15 mov eax, dword ptr [0x87cb9c] -> read
  REF#6 0x7d4b31 mov edx, dword ptr [0x87cb98] -> read
  REF#7 0x7d4b37 mov edi, dword ptr [0x87cb9c] -> read
  Establishes base ecx from 0x87cb98 (used at 0x7d4b20 lea eax, [ecx + ecx*2]) and base edi from 0x87cb9c (used at 0x7d4b46 mov dword ptr [edi], ecx).

owner 30650: start 0x7d4b92, end 0x7d4bce, 25 rows.
  REF#8 0x7d4b96 mov ecx, dword ptr [0x87cba4] -> read

owner 30674: start 0x7d58f0, end 0x7d5a2d, 102 rows.
  REF#9 0x7d5952 mov edx, dword ptr [0x87cb98] -> read
  REF#10 0x7d5958 mov ecx, dword ptr [0x87cb9c] -> read
  REF#11 0x7d5976 mov edi, dword ptr [0x87cb98] -> read
  REF#12 0x7d597c mov ebx, dword ptr [0x87cb9c] -> read
  Establishes base edx from 0x87cb98 (used at 0x7d5965 lea ecx, [edx + edx*2]) and base ecx from 0x87cb9c (used at 0x7d5971 and dword ptr [ecx + edi - 4], 0).

owner 30675: start 0x7d5a2e, end 0x7d5a67, 25 rows.
  REF#13 0x7d5a32 mov ecx, dword ptr [0x87cba4] -> read

Store detection: STORE_NONE. No decoded row writes immediate or register into 0x87cba4. All three 0x87cba4 references are mov reg, dword ptr [0x87cba4] reads.

Base-register establishment: 4 loads with bounded-window uses, all in owners 30649 and 30674 (rows 7d4b0f, 7d4b37, 7d5952, 7d5958). Each loads 0x87cb98 or 0x87cb9c into a register later used as a base or index within the same owner.

## PE anchors

pe_sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (match YES).
image_base = 0x400000, e_lfanew = 0x50, section = .data.
VA 0x87cb90 -> RVA 0x47cb90 -> file offset 0x47cb90, exactly matching the card-given file offset.
64-byte raw hex at 0x47cb90:
08000000000000000300000007000000780000000a00000002000000ec9b7f0008000000c09b7f0009000000949b7f000a000000709b7f0010000000449b7f00
First 6 little-endian dword values: 8,0,3,7,120,10 -- matches the prior-evidence dword text 00000008 00000000 00000003 00000007 00000078 0000000a.

Remeasured raw dwords:
0x87cb98 -> file offset 0x47cb98 -> 03000000 -> 3
0x87cb9c -> file offset 0x47cb9c -> 07000000 -> 7
0x87cba0 -> file offset 0x47cba0 -> 78000000 -> 120
0x87cba4 -> file offset 0x47cba4 -> 0a000000 -> 10

## Controls

Corpus sha256 = 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (match YES).
Row count = 1392706 (match YES).

Positive controls: exact addresses 0x7d4992, 0x7d49b9, 0x7d49e6 are ABSENT from the decoded corpus (FAIL at the stated addresses). The card's prior-evidence rows appear 0x100 lower with byte-identical operands: 0x7d4892 push dword ptr [0x87cba0], 0x7d48a9 push dword ptr [0x87cba0], 0x7d48de mov ecx, dword ptr [0x87cba4], all operand_match YES (minus-0x100 control PASS). This is reported as-is, not silently mapped.

Negative controls: 0x87cb99, 0x87cb9d, 0x87cba1, 0x87cba3, 0x87cba5 each yield 0 exact decoded rows (PASS).

Output files: evidence.py and result.txt both LF only, zero CR, zero backtick bytes (verified by byte count).

## Turn accounting

Requested budget = 80 turns. Actual turns used in this card: 8 (1 environment/sample probe, 1 script write, 1 first run, 1 PE diagnostic, 3 Edit-fix rounds, 1 final run plus byte checks, 1 summary write). Delivered well within budget. The single mandatory streaming pass over insn.tsv was executed in evidence.py; all later reruns re-executed that same single-pass script, never splitting a fact into separate probe commands.
