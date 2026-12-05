# S347 R347 Card A SUMMARY - Static role of 0x7cd9f5 and 0x7cda56

## Verdict

H2 (qualified): the two targets are independent ret-bounded helpers resolved entirely from the static corpus, but both use imported APIs and neither references the tracked globals or writes a vtable-like immediate. H1 is refuted because the two bodies have different IAT profiles/roles and neither is a thin pure allocator wrapper. H3 is refuted because all ret boundaries, direct-call targets, bytes and IAT slots resolve cleanly.

No runtime execution claim is made. No stack-slot-to-heap inference is made. No claim that the two 0x7c947e/0x7c948d calls execute together is made.

## Caller evidence

Rows verified unique in TSV and byte-matched against PE:

- 0x7c947e: bytes e872450000, call 0x7cd9f5, decoded rel32 target 0x7cd9f5.
- 0x7c9484: bytes e88a660000, call 0x7cfb13, decoded rel32 target 0x7cfb13.
- 0x7c948d: bytes e8c4450000, call 0x7cda56, decoded rel32 target 0x7cda56.

Context anchors: 0x7c946e push esi; 0x7c94bb ret.

## Body 0x7cd9f5

- Range: 0x7cd9f5 .. 0x7cda55 inclusive, 37 instruction rows.
- Preceding ret: 0x7cd9f4. Final ret row: 0x7cda55 bytes c3.
- IAT calls (2):
  - 0x7cda32 ff15f4117e00 -> slot 0x7e11f4 = KERNEL32.dll InitializeCriticalSection hint 426.
  - 0x7cda4d ff15e8117e00 -> slot 0x7e11e8 = KERNEL32.dll EnterCriticalSection hint 102.
- Tracked globals 0xb78b88/0xb78b90/0xb78b98: 0 references.
- Vtable-like immediate hits: 0; immediate writes: 0.
- Local calls decoded in body: 0x7c9430 at 0x7cda10, 0x7cd917 at 0x7cda1e, 0x7cd9f5 at 0x7cda26 (self-recursive/entry edge), 0x7c93e8 at 0x7cda3c, 0x7cda56 at 0x7cda44.
- Key byte evidence: 833c85a8c2870000 cmp dword ptr [eax*4 + 0x87c2a8], 0 at 0x7cd9fc; 8d3485a8c28700 lea esi, [eax*4 + 0x87c2a8] at 0x7cda04; 6a18 push 0x18 at 0x7cda0e before the 0x7c9430 call; 893e mov dword ptr [esi], edi at 0x7cda38.
- Static role: critical-section-initializing helper with a conditional allocation path. It indexes a table at 0x87c2a8 by an argument, allocates a 0x18-byte object through the 0x7c9430 path when the slot is empty, initializes a critical section on the new object, and always enters the critical section on the object at the end. It is not a plain allocator wrapper and not the format helper; it is the initializing/state helper.

## Body 0x7cda56

- Range: 0x7cda56 .. 0x7cda6a inclusive, 7 instruction rows.
- Preceding ret: 0x7cda55. Final ret row: 0x7cda6a bytes c3.
- IAT calls (1):
  - 0x7cda63 ff15ec117e00 -> slot 0x7e11ec = KERNEL32.dll LeaveCriticalSection hint 449.
- Tracked globals 0xb78b88/0xb78b90/0xb78b98: 0 references.
- Vtable-like immediate hits: 0; immediate writes: 0.
- Key byte evidence: ff3485a8c28700 push dword ptr [eax*4 + 0x87c2a8] at 0x7cda5c immediately before ff15ec117e00 call dword ptr [0x7e11ec] at 0x7cda63.
- Static role: thin critical-section release helper. It loads the per-index critical section from the same 0x87c2a8 table and calls LeaveCriticalSection. It is neither allocator nor format helper; it is the paired teardown/state helper.

## Distinguishing allocator / format / state

No vtable immediate write and no tracked-global reference exists in either body, so neither body is a constructor-style or format-style helper under byte-level evidence. The only imported APIs are KERNEL32 critical-section functions. The allocator-like operation in 0x7cd9f5 is delegated to 0x7c9430 with a 0x18 size argument, not an inline imported allocator call; 0x7cda56 has no allocation at all. Therefore, among the offered labels, 0x7cd9f5 is the state helper that may allocate, and 0x7cda56 is the state helper that releases; there is no format helper here.

## Entry edges

- 0x7cd9f5: 55 decoded E8 rel32 edges in the corpus. Includes the queried source 0x7c947e and internal source 0x7cda26.
- 0x7cda56: 71 decoded E8 rel32 edges in the corpus. Includes the queried source 0x7c948d and internal source 0x7cda44.
- Fake targets one byte after each real target: 0x7cd9f6 edges 0; 0x7cda57 edges 0. Negative controls pass.

## Hashes and controls

- TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e: expected match True.
- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476: expected match True.
- TSV physical lines 1392706, parsed rows 1392706, parse failures 0.
- PE image base 0x400000; sections .text, .rdata, .data, .rsrc, .detour listed in result.txt.
- Controls all True: hashes, row count, caller rows unique, image base, fake-target edges zero, body entries push ebp, TSV/PE bytes equal at both body entries and final rets.

## Requested versus actual turns

Requested budget: 80 turns. Actual main-agent assistant turns used for this card: 12. No win-main launch, no whole-text detail disassembly, no prohibited file modification.
