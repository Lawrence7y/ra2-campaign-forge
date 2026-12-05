# S348 R348 Card A Summary

Verdict: H3.

H3 is selected only from emitted output because the corpus-wide InitializeCriticalSection count is 10, not 1, and 0x7c93f5 is absent as an instruction row. The static producer of the push 0x18 call in 0x7cd9f5 is 0x7c9430, but 0x7cd9f5 is not the unique static initializer producer.

## Hashes and controls

TSV sha256 actual and expected: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e; match True; physical lines 1392706 expected 1392706 match True; CR lines 0; parse failures 0.

PE sha256 actual and expected: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; match True; image base 0x400000; SizeOfImage 0x796000.

Hash and row-count controls PASS. PE/TSV byte controls PASS for each real body entry and final ret; 0x7c93f5 has no instruction row, so its PE/TSV control is SKIP. Fake-target E8 controls PASS with zero edges at 0x7c9431, 0x7cd918, 0x7c93e9 and 0x7c93f6.

Artifact hashes: evidence.py sha256 440c7dce223a68d393c8d33969d799fbe371e9489e6a7325fa075564c8456d52, 17042 bytes, 412 LF lines. result.txt sha256 d5c86a728ed465d533f6fa521aa82d812a6b3b584d7b4782ae28890ab5b689e3, 38258 bytes, 644 LF lines. Both files contain zero CR bytes and zero backticks.

## Exact body ranges and row counts

0x7c9430: entry row present; preceding ret 0x7c942f bytes c3; body 0x7c9430 through 0x7c9441; final ret bytes c3; 6 rows.

0x7cd917: entry row present; preceding ret 0x7cd90b bytes c3; body 0x7cd90c through 0x7cd93b; final ret bytes c3; 13 rows.

0x7c93e8: entry row present; preceding ret 0x7c93e5 bytes c21000; body 0x7c93e8 through 0x7c9416; final ret bytes c3; 20 rows.

0x7c93f5: zero-absence, not an instruction row in the corpus; ret-bounded window mechanically reported as preceding ret 0x7c93e5 through final ret 0x7c9416, 20 rows, but it is not an independent body at 0x7c93f5.

All instruction rows are in result.txt section 2.

## IAT resolution inside the four bodies

0x7c9430: ZERO indirect calls.

0x7cd917: one indirect call at 0x7cd933, bytes ff15a0c28700, slot 0x87c2a0, resolve NOT_IMPORT, operands dword ptr [0x87c2a0]. This slot is not in the PE import table.

0x7c93e8: ZERO indirect calls.

0x7c93f5: ZERO indirect calls in the mechanically reported window.

Relevant PE imports: 0x7e11e8 KERNEL32.dll EnterCriticalSection hint 102; 0x7e11ec KERNEL32.dll LeaveCriticalSection hint 449; 0x7e11f4 KERNEL32.dll InitializeCriticalSection hint 426; 0x7e1278 KERNEL32.dll HeapAlloc hint 409; 0x7e127c KERNEL32.dll HeapFree hint 415.

## Tracked globals and vtable-like immediates

For each of the four reported windows, tracked-global references to 0xb78b88, 0xb78b90 and 0xb78b98 are 0. Vtable-like immediate writes are 0 in all four windows. Corresponding hit counts are 2, 6, 6 and 6, all with write=False; no tracked global and no vtable-like immediate write appears.

## Whole-corpus import counts

InitializeCriticalSection: 10 literal-slot indirect calls at 0x407566, 0x40947f, 0x411bc1, 0x7a2fce, 0x7a41ae, 0x7ad41e, 0x7cda32, 0x7d2e2a, 0x7d93f4 and 0x7d96e5.

EnterCriticalSection: 35. LeaveCriticalSection: 49. HeapAlloc: 5 at 0x7c94b3, 0x7cf78c, 0x7cfe78, 0x7d0ffa and 0x7d33c9.

Therefore 0x7cda32 is not the only InitializeCriticalSection static call; 0x7cd9f5 is not the unique static initializer producer. Register-indirect calls are not slot-bearing call rows and are outside this enumeration.

## Entry edges

Decoded E8 rel32 edge counts by target: 0x7c9430 has 54; 0x7cd917 has 10; 0x7c93e8 has 172; 0x7c93f5 has 0. Fake targets one byte after each real target all have 0. Full source and raw bytes are in result.txt section 6.

## Producer chain

Inside the 0x7cd9f5 ret-bounded body, preceding ret 0x7cd9f4 through final ret 0x7cda55, 37 rows, the row 0x7cda0e pushes 0x18 and the next direct call is 0x7cda10 to 0x7c9430. The table address 0x87c2a8 appears in the lea at 0x7cda04 and in the compare at 0x7cd9fc. The table-store row at 0x7cda38 is mov dword ptr [esi], edi after the InitializeCriticalSection call at 0x7cda32. Static producer selected by the card rule is 0x7c9430.

HeapAlloc slot 0x7e1278 resolves inside the nested helper body reached through 0x7c943a to 0x7c9442 to 0x7c946e, not inside the literal 0x7c9430 ret-bounded body. No runtime allocation, runtime order, CFG-joined function identity or heap-object interpretation of a stack slot is claimed. Mechanical next-ret boundaries are literal per the card rule, not CFG-based.

## Turns

Requested budget: 80 turns. Actual main-session tool invocations to produce evidence.py, result.txt and SUMMARY_A.md: 17.
