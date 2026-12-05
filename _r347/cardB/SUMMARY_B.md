# S347 R347 Card B summary

## Verdict

H3: the branch depends on a runtime register that cannot be resolved from static bytes.

The jump at 0x7c947a is 'ja 0x7c949d'. The flag-setting compare is 'cmp esi, dword ptr [0x87c584]' at 0x7c9473. The absolute memory operand has static value 0x000003f8, but the other operand is runtime register 'esi', loaded at 0x7c946f from 'dword ptr [esp + 8]'. Therefore CF and ZF cannot be fixed without runtime knowledge, and static evidence cannot select a unique path. The instruction immediately before the ja is 'push edi' at 0x7c9479, which is not a compare and does not set flags.

Requested turn budget: 80. Actual turn count: not instrumented by harness.

## Hashes and corpus

- TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (expected match: true)
- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (expected match: true)
- TSV physical lines: 1392706 (expected match: true), parse failures: 0
- PE image base: 0x400000 (expected match: true)
- Body rows retained: 30, duplicate addresses: 0, bounded detail decode failures: none

## Static dword

- Address: 0x87c584, section .data, file offset 0x47c584
- Raw bytes: f8030000
- Little-endian value: 0x000003f8
- Big-endian interpretation: 0xf8030000
- Compare encoding at 0x7c9473: 3b3584c58700 = 'cmp esi, dword ptr [0x87c584]'

## Full body row dump

'''
0x7c946e 56               push esi
0x7c946f 8b742408         mov esi, dword ptr [esp + 8]
0x7c9473 3b3584c58700     cmp esi, dword ptr [0x87c584]
0x7c9479 57               push edi
0x7c947a 7721             ja 0x7c949d
0x7c947c 6a09             push 9
0x7c947e e872450000       call 0x7cd9f5
0x7c9483 56               push esi
0x7c9484 e88a660000       call 0x7cfb13
0x7c9489 6a09             push 9
0x7c948b 8bf8             mov edi, eax
0x7c948d e8c4450000       call 0x7cda56
0x7c9492 83c40c           add esp, 0xc
0x7c9495 85ff             test edi, edi
0x7c9497 7404             je 0x7c949d
0x7c9499 8bc7             mov eax, edi
0x7c949b eb1c             jmp 0x7c94b9
0x7c949d 85f6             test esi, esi
0x7c949f 7503             jne 0x7c94a4
0x7c94a1 6a01             push 1
0x7c94a3 5e               pop esi
0x7c94a4 83c60f           add esi, 0xf
0x7c94a7 83e6f0           and esi, 0xfffffff0
0x7c94aa 56               push esi
0x7c94ab 6a00             push 0
0x7c94ad ff359c8bb700     push dword ptr [0xb78b9c]
0x7c94b3 ff1578127e00     call dword ptr [0x7e1278]
0x7c94b9 5f               pop edi
0x7c94ba 5e               pop esi
0x7c94bb c3               ret
'''

Instruction before ja: 0x7c9479 'push edi', not a cmp.
Flag-setting compare: 0x7c9473 'cmp esi, dword ptr [0x87c584]'.
Ja row count: 1. Decoded ja target: 0x7c949d. Fallthrough next address: 0x7c947c.

## Path edge lists

Fallthrough path 0x7c947c..0x7c949c (all E8 direct calls):

- 0x7c947e 'e872450000' call 0x7cd9f5
- 0x7c9484 'e88a660000' call 0x7cfb13
- 0x7c948d 'e8c4450000' call 0x7cda56

Branch path 0x7c949d..0x7c94bb (indirect IAT call):

- 0x7c94b3 'ff1578127e00' call dword ptr [0x7e1278], IAT slot 0x7e1278, KERNEL32.dll!HeapAlloc

The branch path contains no E8 direct calls; the fallthrough path contains the 0x7cfb13 call and no HeapAlloc IAT call.

## Byte anchors and negative controls

Real anchors, PE bytes equal TSV bytes in every case:

- cmp 0x7c9473: 3b3584c58700
- ja 0x7c947a: 7721
- E8 0x7c947e: e872450000
- E8 0x7c9484: e88a660000
- E8 0x7c948d: e8c4450000
- HeapAlloc IAT 0x7c94b3: ff1578127e00

Fake anchors one byte after each real anchor: zero exact byte matches. All real anchors equal: true. Fake anchors all zero: true. E8 anchor count: 3 (expected 3).

## Controls

Positive:

- P1 TSV hash: true
- P2 PE hash: true
- P3 row count: true
- P4 parse failures zero: true
- P5 ja row exactly once: true
- P6 ja target 0x7c949d: true
- P7 fallthrough next 0x7c947c: true
- P8 real anchors PE equals TSV: true
- P9 E8 anchor count three: true
- P10 bounded decode no failures: true
- P11 image base 0x400000: true

Negative:

- N1 fake anchor zero matches: true
- N2 body duplicate addresses zero: true

## Flag semantics argument

'ja' is taken exactly when CF=0 and ZF=0 after the flag-setting compare. The compare is 'cmp esi, dword ptr [0x87c584]'. Only the memory operand is static: 0x000003f8. The left operand is 'esi', loaded from runtime stack memory at 0x7c946f. Without a runtime value for 'esi', neither CF nor ZF can be fixed. H1 and H2 both require a determined path; therefore the emitted static evidence selects H3.
