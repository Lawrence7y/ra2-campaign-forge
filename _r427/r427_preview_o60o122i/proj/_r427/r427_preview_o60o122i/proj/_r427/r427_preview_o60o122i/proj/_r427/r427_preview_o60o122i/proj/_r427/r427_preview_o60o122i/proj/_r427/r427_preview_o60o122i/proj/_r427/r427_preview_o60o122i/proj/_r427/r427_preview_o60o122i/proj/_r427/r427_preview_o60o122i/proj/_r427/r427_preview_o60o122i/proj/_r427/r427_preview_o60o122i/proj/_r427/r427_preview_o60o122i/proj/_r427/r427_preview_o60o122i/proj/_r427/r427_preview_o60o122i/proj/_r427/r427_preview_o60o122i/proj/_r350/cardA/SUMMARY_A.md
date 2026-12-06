# S350 R350 Card A Summary

## Verdict

H2. Static bytes in the ret-bounded body from 0x7cd9f4 to 0x7cda55 do not support H1: the object is not written as a 4-byte scalar plus five function-pointer immediates, and no failure-path table store into global 0x87c2a8 exists in this body.

All claims are static only. No claim is made that gamemd.exe was run, that an object was actually allocated, that the failure path was taken, or about runtime behavior beyond the emitted bytes.

## Exact body range and row count

Nearest preceding ret is 0x7cd9f4. Body spans 0x7cd9f4 through final ret at 0x7cda55 inclusive. The TSV contains 38 instruction rows in this range; both boundaries decode as ret.

The card's quoted byte sequence is partly inconsistent with this TSV: the observed call at 0x7cda10 is call 0x7c9430 (bytes e81bbaffff), but the next instruction at 0x7cda15 in the TSV is mov edi,eax (8bf8), not mov esi,eax (8bf859); pop ecx is at 0x7cda17. The test/je pair is at 0x7cda18 (85ff test edi,edi) and 0x7cda1a (7508 jne 0x7cda24), with no je opcode at 0x7cda1b. The allocation-success target is 0x7cda24; the allocation-failure fallthrough target is 0x7cda1c (push 0x11; call 0x7cd917; pop ecx), and it contains no table store.

## Store layout table

Only one esi-based store exists in the body:

| Address | Bytes | Effective address | Value source | Controlling branch |
|---|---|---|---|---|
| 0x7cda38 | 893e | dword ptr [esi+0] | edi, the 0x18 allocation result | fallthrough of jne 0x7cda30 when cmp dword ptr [esi],0 at 0x7cda2b finds equal |

No stores to esi+4, esi+8, esi+12, esi+16, or esi+20 exist in this body. No store instruction in this body writes global 0x87c2a8 or 0x87c2a0.

Global references in the body: 0x7cda04 lea esi,[eax*4+0x87c2a8] and 0x7cdafc-relative cmp dword ptr [eax*4+0x87c2a8],0 at 0x7cd9fc are reads/address computation indexed by ebp+8, not stores. 0x87c2a0 appears only as an IAT slot at 0x7cd933, outside this body.

## Branch association

Allocation test: 85ff test edi,edi at 0x7cda18, 7508 jne 0x7cda24 at 0x7cda1a. Success goes to 0x7cda24; failure falls through to 0x7cda1c. The failure block pushes 0x11, calls 0x7cd917, pops ecx and rejoins at 0x7cda24; it performs no table write. Therefore the claimed failure-path publisher into 0x87c2a8 does not exist in this body.

The store 893e mov dword ptr [esi],edi at 0x7cda38 is controlled by cmp dword ptr [esi],0 at 0x7cda2b and jne 0x7cda30. If [esi] is nonzero, control goes to call 0x7c93e8; if zero, it falls through through InitializeCriticalSection at 0x7cda32 and then stores edi into [esi]. This store is not conditional on allocation failure; edi is the allocation result from the success path.

## IAT resolution

| Address | Bytes | IAT slot | DLL | Function | Hint |
|---|---|---|---|---|---|
| 0x7cda32 | ff15f4117e00 | 0x7e11f4 | KERNEL32.dll | InitializeCriticalSection | 426 |
| 0x7cda4d | ff15e8117e00 | 0x7e11e8 | KERNEL32.dll | EnterCriticalSection | 102 |

Zero other IAT calls occur in this body. Other calls in the body are direct: 0x7c9430, 0x7cd917, 0x7cd9f5 (recursive), 0x7c93e8, 0x7cda56. None of these direct calls are IAT slots.

## Controls

TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e matches expected: True. PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 matches expected: True. TSV physical data lines 1392705, parse failures 0. Image base 0x400000. Every body instruction's raw bytes match the PE at its virtual address: True. All 18 fake targets at real address plus one decode to a different mnemonic and operands: True. Positive controls: both hashes match, both body boundaries are ret, body row count 38. Negative control: parse failures 0. result.txt has zero CR and zero backticks.

## Requested versus actual turn count

Requested budget: 80 turns. Actual assistant turns spent on this card: 7 (one environment survey, five repair-and-rerun cycles for evidence.py, one final generation plus summary write). No subagents were used; harness-mem-budget reported MAX_SUBAGENTS=4 but the work was completed in the main session. No dynamic execution was attempted.
