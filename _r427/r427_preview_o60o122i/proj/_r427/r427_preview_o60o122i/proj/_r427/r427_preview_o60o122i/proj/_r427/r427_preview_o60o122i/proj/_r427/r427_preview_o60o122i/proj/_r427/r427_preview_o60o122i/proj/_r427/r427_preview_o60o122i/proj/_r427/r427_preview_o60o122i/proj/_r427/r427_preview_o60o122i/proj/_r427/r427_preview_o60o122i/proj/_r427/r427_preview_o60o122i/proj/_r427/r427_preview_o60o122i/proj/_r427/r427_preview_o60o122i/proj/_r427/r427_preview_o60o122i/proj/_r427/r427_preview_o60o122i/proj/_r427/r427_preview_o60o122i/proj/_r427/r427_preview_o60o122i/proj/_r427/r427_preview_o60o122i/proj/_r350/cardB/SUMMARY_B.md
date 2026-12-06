# S350 R350 Card B Summary

Verdict: H2

## Basis

Static corpus contains exactly one writer to global dword 0xb782c8: 0x7d06d2, bytes a3c882b700, mov dword ptr [0xb782c8], eax. The other three references are reads at 0x7d06ca, 0x7d06e2 and 0x7d06e8. Total corpus references to 0xb782c8: 4 (3 reads, 1 write).

The writer body is bounded 0x7d0681..0x7d06e1 with 44 instruction rows. The immediate source of the stored eax is 0x7d06c6 mov eax, dword ptr [esp + 0xc], not an IAT slot address loaded into eax. The preceding direct call 0x7cd9f5 is a critical-section helper whose body contains IAT calls to KERNEL32.dll InitializeCriticalSection and EnterCriticalSection; the following direct call 0x7cda56 contains LeaveCriticalSection. No IAT call appears inside the writer body itself. Therefore the H1 condition “loads an import slot address into eax and stores it” is not satisfied.

The three callers of 0x7d06e8 all have exactly one immediate push before the call and all test eax with test eax, eax immediately after. However their immediate result handling differs:
- 0x7c9461: push [esp+4], then 85c0 test eax,eax, 59 pop ecx, 75de jne 0x7c9449; branch target goes back into earlier comparison logic.
- 0x7d1063: push esi, then 85c0 test eax,eax, 59 pop ecx, 0f8504ffffff jne 0x7d0f75; long-displacement jne into allocation/retry logic.
- 0x7d33df: push esi, then 85c0 test eax,eax, 59 pop ecx, 7414 je 0x7d33fd; short je exits to epilogue path.

Result-handling byte sequences are not identical (75de, 0f8504ffffff, 7414), and caller bodies are not byte-identical. This satisfies H2 on caller divergence and on absence of an import-slot source.

## Writer body

Ret-bounded body containing 0x7d06d2: start 0x7d0681, end 0x7d06e1, 44 rows.

Exact instruction rows are in result.txt Section 3. Key rows:
- 0x7d06be 56 push esi
- 0x7d06bf 6a09 push 9
- 0x7d06c1 e82fd3ffff call 0x7cd9f5
- 0x7d06c6 8b44240c mov eax, dword ptr [esp + 0xc]
- 0x7d06ca 8b35c882b700 mov esi, dword ptr [0xb782c8]
- 0x7d06d0 6a09 push 9
- 0x7d06d2 a3c882b700 mov dword ptr [0xb782c8], eax
- 0x7d06d7 e87ad3ffff call 0x7cda56
- 0x7d06dc 59 pop ecx
- 0x7d06dd 8bc6 mov eax, esi
- 0x7d06df 59 pop ecx
- 0x7d06e0 5e pop esi
- 0x7d06e1 c3 ret

Writer source resolution: value stored is the stack dword loaded at 0x7d06c6 from [esp+0xc]. Static evidence does not identify that stack dword as an import slot address. No IAT call occurs in the writer body.

## Caller bodies and row counts

- 0x7c9461: body 0x7c9442..0x7c946d, 17 rows. Call row 0x7c9461 e882720000 call 0x7d06e8.
- 0x7d1063: body 0x7d0f45..0x7d107c, 126 rows. Call row 0x7d1063 e880f6ffff call 0x7d06e8.
- 0x7d33df: body 0x7d3374..0x7d33fc, 55 rows. Call row 0x7d33df e804d3ffff call 0x7d06e8.

Exact instruction rows are in result.txt Section 4.

## Caller equivalence table

| Caller | immediate push count | immediate push bytes | test after call | result handling bytes |
|---|---:|---|---|---|
| 0x7c9461 | 1 | ff742404 | 85c0 test eax,eax | 85c0;59;75de |
| 0x7d1063 | 1 | 56 | 85c0 test eax,eax | 85c0;59;0f8504ffffff |
| 0x7d33df | 1 | 56 | 85c0 test eax,eax | 85c0;59;7414 |

Push-and-test equivalent: false when exact push operands are compared; all three have one immediate push and test eax,eax, but the pushed operand bytes differ for 0x7c9461. Result handling sequence identical: false. Bodies byte-identical: false.

## Controls

- TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, expected match true.
- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, expected match true.
- Image base 0x400000, expected match true.
- TSV physical lines 1392706, parsed rows 1392706, parse failures 0, expected match true.
- PE/TSV byte checks at all 4 global references and all 4 anchor addresses passed.
- Fake-target controls at writer+1 and each caller+1: no row exists for any fake target, therefore no matching write and no E8 edge; all passed.
- Positive controls all passed: true. Negative controls all clean: true.

## Scope

Verdict is from static bytes only. No claim is made that the callback is installed or invoked at runtime, that any IAT slot equals a runtime function, or that the stored stack dword has a runtime value.

## Turns

Requested budget: 80 turns. Actual model turns for this executor session: 15 (including card read, environment recon, script writes/patches, runs, evidence reads and this summary write).
