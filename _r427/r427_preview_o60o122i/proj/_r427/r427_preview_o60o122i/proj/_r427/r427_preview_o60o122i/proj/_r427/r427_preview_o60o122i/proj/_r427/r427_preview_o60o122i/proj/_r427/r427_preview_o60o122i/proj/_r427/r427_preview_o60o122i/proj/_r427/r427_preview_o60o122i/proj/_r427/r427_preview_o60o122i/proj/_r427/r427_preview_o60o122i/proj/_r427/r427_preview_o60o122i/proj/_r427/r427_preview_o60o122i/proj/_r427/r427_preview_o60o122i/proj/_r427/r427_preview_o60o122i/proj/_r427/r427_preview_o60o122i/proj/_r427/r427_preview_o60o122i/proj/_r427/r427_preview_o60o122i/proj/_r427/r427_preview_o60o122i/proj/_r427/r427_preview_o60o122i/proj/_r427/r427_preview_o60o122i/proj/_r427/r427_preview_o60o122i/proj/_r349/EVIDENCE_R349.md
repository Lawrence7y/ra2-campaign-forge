# R349 Evidence

## Question and discriminating observation

Q1 asks what arguments are statically pushed before HeapAlloc at 0x7c94b3 and what the 0x7c945d branch to 0x7d06e8 does. The distinguishing observation is the exact push byte sequence, the import slot resolution, the ret-bounded bodies, the global writer or reader sets and decoded E8 edges to the callback entry.

Q2 asks whether the ten literal InitializeCriticalSection call sites share a ret-bounded caller body or table 0x87c2a8 or adjacent 0x87c2a0. The distinguishing observation is the exact boundary pair of each call containing body, per-body table reference counts and vtable-like immediate writes.

## Corpus identity and controls

TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e; 1392706 physical lines, 0 parse failures, 0 CR. PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; image base 0x400000. Lead recompute _r349/lead/lead_recompute.txt 61/61 PASS, ALL_LEAD_ASSERTIONS_PASS=True.

## Q1 findings

The four bodies are distinct: 0x7c9430..0x7c9441 6 rows; 0x7c9442..0x7c946d 16 rows; 0x7c946e..0x7c94bb 30 rows; 0x7d06e8 has 11 rows to its first ret at 0x7d06ff and full extent 0x7d06e8..0x7d0702 with 13 rows and two rets. Only 0x7c946e contains the HeapAlloc IAT call at 0x7c94b3: bytes ff1578127e00, slot 0x7e1278, KERNEL32.dll HeapAlloc hint 409. No IAT call is inside 0x7c9430 or 0x7c9442.

The immediately preceding contiguous cdecl pushes are exactly three: 0x7c94ad ff359c8bb700 push [0xb78b9c], 0x7c94ab 6a00 push 0, 0x7c94aa 56 push esi. Earlier rows 0x7c94a4 83c60f add esi,0xf and 0x7c94a7 83e6f0 and esi,0xfffffff0 round the incoming size up to 16. So the static call presents handle, flags 0 and rounded size; there is no fourth contiguous argument in this chain.

The 0x7c945d branch calls 0x7d06e8. That body loads 0xb782c8 into eax, tests it, pushes [esp+4] and calls eax; it is a global function-pointer callback body. 0xb782c8 has exactly one writer at 0x7d06d2 a3c882b700, outside the callback body. Three decoded E8 edges target 0x7d06e8: 0x7c9461, 0x7d1063 and 0x7d33df. Direct jump edges and absolute or RVA dword pointers to the entry are zero, and the fake target 0x7d06e9 has zero E8 edges.

0xb78b9c has exactly one writer at 0x7cf6ca a39c8bb700. 0xb782c4 has three reads and no writer: 0x7c9430, 0x7d1059 and 0x7d33d5. Verdict H1 with the explicit qualification that the contiguous push chain contains three arguments, not four.

## Q2 findings

All ten literal calls use slot 0x7e11f4, KERNEL32.dll InitializeCriticalSection hint 426. They fall into ten distinct ret-bounded bodies with boundary pairs 0x40754f/0x407628, 0x40946a/0x4094a4, 0x411aff/0x411cd3, 0x7a2fb5/0x7a2fdd, 0x7a4195/0x7a41bd, 0x7ad406/0x7ad438, 0x7cd9f4/0x7cda55, 0x7d2da5/0x7d2e6d, 0x7d93a0/0x7d94c3 and 0x7d96a7/0x7d9706.

Only the 0x7cd9f5 body references 0x87c2a8, with the cmp at 0x7cd9fc and lea at 0x7cda04. 0x87c2a0 has one corpus reference at 0x7cd933 and none of the ten bodies references it. All tracked globals 0xb78b88, 0xb78b90 and 0xb78b98 have zero references in the ten bodies. Five unrelated bodies have vtable-like immediate writes; body 6 has none. Verdict is H3 under the literal card rule because of those unrelated writes, with the structural result matching H2: no shared table mechanism across the ten critical-section callers.

## Artifacts

- _r349/cardA/evidence.py, result.txt, SUMMARY_A.md
- _r349/cardB/evidence.py, result.txt, SUMMARY_B.md
- _r349/lead/lead_recompute.py, lead_recompute.txt
- _r349/wait_2139_2140.txt
