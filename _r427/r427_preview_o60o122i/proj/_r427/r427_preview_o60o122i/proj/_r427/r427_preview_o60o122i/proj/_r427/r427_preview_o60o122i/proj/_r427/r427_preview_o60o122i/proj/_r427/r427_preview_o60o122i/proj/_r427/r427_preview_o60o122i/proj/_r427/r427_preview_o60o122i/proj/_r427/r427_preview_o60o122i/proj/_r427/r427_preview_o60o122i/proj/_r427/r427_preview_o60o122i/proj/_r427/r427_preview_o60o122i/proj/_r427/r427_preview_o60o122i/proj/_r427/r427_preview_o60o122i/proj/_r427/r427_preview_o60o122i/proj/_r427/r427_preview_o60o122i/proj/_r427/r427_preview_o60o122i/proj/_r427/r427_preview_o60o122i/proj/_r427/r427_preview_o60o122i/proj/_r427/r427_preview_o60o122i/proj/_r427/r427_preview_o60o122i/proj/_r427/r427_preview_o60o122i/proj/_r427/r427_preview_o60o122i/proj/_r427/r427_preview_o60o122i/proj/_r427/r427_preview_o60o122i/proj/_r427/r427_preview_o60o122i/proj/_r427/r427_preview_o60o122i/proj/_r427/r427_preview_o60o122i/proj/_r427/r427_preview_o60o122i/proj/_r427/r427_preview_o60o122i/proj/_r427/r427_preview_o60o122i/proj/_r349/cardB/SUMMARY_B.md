# S349 R349 Card B - SUMMARY_B

## Verdict

H3 (literal reading): the ten call sites fall into ten distinct ret-bounded bodies and no body other than body 6 references 0x87c2a8 or 0x87c2a0, which structurally matches H2; however H3 is selected because the card defines H3 to include "any body writes a vtable-like immediate or uses the tracked globals", and bodies 0, 2, 3, 4 and 5 do write image-base-range immediates into memory (vtable-like writes). No tracked global is referenced by any body, and body 6 (the 0x7cd9f5 body) has zero vtable-like immediate writes. There is no evidence of a shared state-table initialization mechanism spanning multiple InitializeCriticalSection call sites, and 0x7cd9f5 is the entry of an independent per-index lazy-initialization function that uses a single table base 0x87c2a8.

Structural sub-result: H2's structural half holds (10 calls, 10 exact-boundary bodies, only body 6 references 0x87c2a8), but H2 as written also requires "none besides 0x7cd9f5 references 0x87c2a8 or 0x87c2a0" AND is the alternative to H3; because the vtable-write clause of H3 is satisfied elsewhere in the corpus, the disciplined verdict is H3 with this explicit caveat.

No runtime claim is made. No claim that two call sites execute in the same run. No inference beyond static TSV/PE evidence.

## Evidence provenance

TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (expected match YES), physical lines 1392706 (expected 1392706, match YES), parse failures 0, CR-terminated lines 0.
PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (expected match YES).
IMAGE_BASE 0x400000, SIZE_OF_IMAGE 0x796000, sections .text .rdata .data .rsrc .detour (full table in result.txt section 1).
IAT slot: KERNEL32.dll!InitializeCriticalSection at VA 0x7e11f4, hint 0x1aa. Only literal byte form ff15f4117e00.
One bounded TSV streaming pass and one bounded PE parse were used; no gamemd.exe launch, no whole-text detail disassembly.

## Ten call sites and exact body groups

Ten literal calls, all resolving to slot 0x7e11f4, all PE/TSV bytes OK. Group count 10: no two calls share a ret-bounded body.

Group table (prev_ret / end_ret / row_count / call addr / body index):
1. 0x40754f / 0x407628 / 57 rows / call 0x407566 / body 0
2. 0x40946a / 0x4094a4 / 23 rows / call 0x40947f / body 1
3. 0x411aff / 0x411cd3 / 140 rows / call 0x411bc1 / body 2
4. 0x7a2fb5 / 0x7a2fdd / 18 rows / call 0x7a2fce / body 3
5. 0x7a4195 / 0x7a41bd / 18 rows / call 0x7a41ae / body 4
6. 0x7ad406 / 0x7ad438 / 19 rows / call 0x7ad41e / body 5
7. 0x7cd9f4 / 0x7cda55 / 37 rows / call 0x7cda32 / body 6
8. 0x7d2da5 / 0x7d2e6d / 73 rows / call 0x7d2e2a / body 7
9. 0x7d93a0 / 0x7d94c3 / 103 rows / call 0x7d93f4 / body 8
10. 0x7d96a7 / 0x7d9706 / 34 rows / call 0x7d96e5 / body 9

Every instruction row of all ten bodies, with address, raw bytes, mnemonic and operands, is emitted in result.txt section 4. Body entry and final-ret PE byte checks are OK for all ten bodies.

## The 0x7cd9f5 body (body 6)

The address 0x7cd9f5 named in the question is the function entry, not the literal IAT call; the call is at 0x7cda32. Body boundaries 0x7cd9f4 (preceding ret) to 0x7cda55 (following ret), 37 rows.

Key instructions:
- 0x7cd9fc cmp dword ptr [eax*4 + 0x87c2a8], 0
- 0x7cda04 lea esi, [eax*4 + 0x87c2a8]
- 0x7cda0b jne 0x7cda4b
- 0x7cda10 call 0x7c9430 (heap/alloc path, direct call)
- 0x7cda24 push 0x11; 0x7cda26 call 0x7cd9f5 (direct recursive/self call, plain immediate, not a vtable write)
- 0x7cda32 call dword ptr [0x7e11f4] = KERNEL32!InitializeCriticalSection
- 0x7cda38 mov dword ptr [esi], edi (store allocated object into table slot)
- 0x7cda4b push dword ptr [esi]; 0x7cda4d call dword ptr [0x7e11e8] = KERNEL32!EnterCriticalSection

This is a per-index lazy critical-section constructor: table 0x87c2a8 is indexed by eax*4, an object is allocated once, stored into the slot, then the same slot is passed to EnterCriticalSection. It is not a shared table initialization shared with other InitializeCriticalSection callers in the static corpus.

## Table reference counts

Per body (0x87c2a8 / 0x87c2a0):
- body 0: 0 / 0
- body 1: 0 / 0
- body 2: 0 / 0
- body 3: 0 / 0
- body 4: 0 / 0
- body 5: 0 / 0
- body 6: 2 / 0 (0x7cd9fc cmp, 0x7cda04 lea)
- body 7: 0 / 0
- body 8: 0 / 0
- body 9: 0 / 0

Total 0x87c2a8 references 2, all in body 6. Total 0x87c2a0 references 0. No other body references either table address; H1's "at least one other body" condition is false.

## Tracked globals

References to 0xb78b88, 0xb78b90 and 0xb78b98 are 0 in every one of the ten bodies (30 count rows all zero). No read or write classification was needed; no body uses the tracked globals.

## Vtable-like immediate writes

Definition used: an instruction whose operands contain an immediate in [imagebase, imagebase+SizeOfImage) and whose destination is a memory operand under a write mnemonic (mov/movq/movd/stosd/xchg). Full hit rows in result.txt section 6.

Write counts by body: body 0 = 7, body 1 = 0, body 2 = 2, body 3 = 1, body 4 = 1, body 5 = 1, body 6 = 0, body 7 = 0, body 8 = 0, body 9 = 0.

Notable writes:
- body 0: 0x40756e/0x407574/0x40757a/0x40758a/0x407590 write into 0x87e77x globals, 0x407580 mov dword ptr [0x87e780], 0x3e8, 0x407618 mov dword ptr [0x87e7f0], eax
- body 2: 0x411c6c mov dword ptr [0x88776c], ecx and 0x411c75 mov dword ptr [0x887770], edx
- body 3: 0x7a2fd4 mov dword ptr [esi], 0x7f7778
- body 4: 0x7a41b4 mov dword ptr [esi], 0x7f77a4
- body 5: 0x7ad429 mov dword ptr [esi], 0x7f78e4

Body 6, the only body touching 0x87c2a8, contains no vtable-like immediate write: its direct call at 0x7cda26 targets 0x7cd9f5 via a relative displacement (classified write NO). The vtable-like writes occur in unrelated bodies and do not connect 0x7cd9f5 to any other critical-section body. This is the sole basis for the literal H3 verdict; if the clause is interpreted as restricted to bodies referencing the shared table, the structural verdict is H2.

## IAT resolution per body

All indirect IAT calls in every body were resolved (result.txt section 8):
- body 0: 0x407566 InitCS; 0x407610 CreateThread (0x7e11f8, hint 0x4a)
- body 1: 0x40947f InitCS
- body 2: 0x411b3b GetCurrentThreadId (0x7e11d0, 0xfa); 0x411bc1 InitCS; 0x411c85 timeBeginPeriod (WINMM.dll 0x7e1538, 0x94); 0x411cab timeSetEvent (WINMM.dll 0x7e1534, 0x9a)
- body 3: 0x7a2fce InitCS
- body 4: 0x7a41ae InitCS
- body 5: 0x7ad41e InitCS; 0x7ad42f InterlockedIncrement (0x7e11c8, 0x1b0)
- body 6: 0x7cda32 InitCS; 0x7cda4d EnterCriticalSection (0x7e11e8, 0x66)
- body 7: 0x7d2e2a InitCS; 0x7d2e3c EnterCriticalSection
- body 8: 0x7d93f4 InitCS; 0x7d9409 EnterCriticalSection; 0x7d9416 LeaveCriticalSection (0x7e11ec, 0x1c1)
- body 9: 0x7d96e5 InitCS; 0x7cda4d-style 0x7d96fd EnterCriticalSection

## Controls

Positive controls: TSV sha256 PASS; PE sha256 PASS; TSV row count PASS (1392706); call count 10 PASS; all ten calls resolve to InitializeCriticalSection PASS; PE and TSV bytes agree at every call site PASS; PE bytes agree at every body entry and final ret PASS.

Negative controls: fake call sites one byte after each real call (0x407567, 0x409480, 0x411bc2, 0x7a2fcf, 0x7a41af, 0x7ad41f, 0x7cda33, 0x7d2e2b, 0x7d93f5, 0x7d96e6) all have no matching import-slot call row (no_row) and no matching byte form; aggregate PASS.

File hygiene: evidence.py and result.txt are LF only, zero CR, zero backticks.

## Turn accounting

Requested budget 80 turns. Actual turns consumed: 5 tool turns (1 reconnaissance command, 1 PE/TSV format probe, 1 pefile field probe, 1 script write, 1 evidence run plus 2 offline extraction/inspection commands reported as part of the run flow; final summary write). Actual tool calls observed: 7. No subagent was spawned; this executor ran directly with the one-pass discipline (single TSV stream, single PE parse, single emit).
