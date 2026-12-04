# R313 Static Evidence: copy engine 0x7d0a20 and the TLS-backed private table at +0x50

All numbers below were measured from decoded TSV rows and bounded PE byte reads. No game launch, no whole-text detail disassembly, no dynamic values, and no gate or FACT_INDEX modification.

## Questions and distinguishing observations

Q1: in the 0x7d482c copy-on-write chain, is 0x7d0a20 a generic byte-copy routine that duplicates the old shared table 0x87cb20 into the newly allocated private table, or a table-specific consumer or registrar? Distinguishing observation: the strict body of 0x7d0a20 must contain a bulk rep movsd loop with [ebp+8] destination, [ebp+0xc] source and [ebp+0x10] byte size, and the three pushes before 0x7d48b1 must resolve to those roles.

Q2: what is the object whose field +0x50 receives the private table, and what is the origin of that table? Distinguishing observation: the strict body of 0x7d140b must be checked for allocation and vtable stores, the IAT slots it calls must be resolved to imported names, and the allocator 0x7c9430 return must be traced into [esi+0x50].

## Corpus anchors and integrity

- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 physical rows.
- ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
- out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.
All three hashes, the row count, 21 PE anchors and every count below were reproduced by lead rule-D in _r313/lead/ruleD_recompute.py and ruleD_recompute.txt.

## Q1 verdict H1, lead rule-D

The strict body of 0x7d0a20 runs from 0x7d0a20 through the first ret at 0x7d0b7e, 121 rows. Prologue: 0x7d0a25 mov esi, [ebp+0xc] (source), 0x7d0a28 mov ecx, [ebp+0x10] (byte size), 0x7d0a2b mov edi, [ebp+8] (destination). At 0x7d0a48 shr ecx,2 converts byte count to dword count, 0x7d0a4b and edx,3 keeps the byte tail, and there are four rep movsd rows at 0x7d0a53, 0x7d0ab0, 0x7d0ad6 and 0x7d0af0 with byte-tail mov rows. This is a generic memcpy, not a table-specific routine.

Direct call xrefs to 0x7d0a20 are 11: 0x7c9549, 0x7c9660, 0x7cc8da, 0x7cdddb, 0x7cde0c, 0x7ce014, 0x7ce02c, 0x7d0fcf, 0x7d1013, 0x7d48b1 and 0x7d5edc. Ten are outside 0x7d482c, confirming general use.

The push window at 0x7d482c is 0x7d48a9 push dword ptr [0x87cba0], 0x7d48af push edi, 0x7d48b0 push eax, 0x7d48b1 call 0x7d0a20. In cdecl reverse order this maps to [ebp+8]=eax new private table, [ebp+0xc]=edi=0x87cb20 old shared table, [ebp+0x10]=[0x87cba0] byte size. The old shared table is therefore copied into the new private table. Verdict H1.

Fakes: 0x7d0a21 has zero direct call xrefs and the byte at 0x7d0a52 is 0x29, not f3a5.

## Q2 verdict H1, lead rule-D

The strict body of 0x7d140b runs from 0x7d140b through the first ret at 0x7d1471, 38 rows. It calls eight targets; IAT resolution by pefile gives 0x7e1200 KERNEL32 GetLastError, 0x7e12b8 KERNEL32 TlsGetValue, 0x7e12ac KERNEL32 TlsSetValue, 0x7e11d0 KERNEL32 GetCurrentThreadId and 0x7e12b4 KERNEL32 SetLastError. The hot path at 0x7d141b is TlsGetValue on the global 0x87c7a8, returning a cached object into esi. The cold path at 0x7d142b calls 0x7d3374 with a 0x74-byte request, then 0x7d145a mov [esi],eax stores the thread id from GetCurrentThreadId and 0x7d1456 or [esi+4],0xffffffff; there is no vtable store and no +0x50 write inside this body. The eax return at 0x7d146d carries the cached or newly created object.

The global 0x87c7a8 has exactly eight exact-token rows corpus-wide; the sole write is 0x7d1395 mov [0x87c7a8],eax in a TLS-init body, and it is read and pushed at 0x7d1413 and 0x7d1439 in the 0x7d140b body and at 0x7d1504 in the destructor-style body. This is a TLS slot index, not a sentinel object.

At 0x7d4881 call 0x7d140b and 0x7d4886 mov esi,eax, the returned object becomes esi. The private table is independently allocated: 0x7c9430 is called at 0x7d4898 with push dword ptr [0x87cba0] at 0x7d4892, and its return is stored at 0x7d48a0 mov [esi+0x50],eax. The allocator strict body is 6 rows with one call and zero memory stores. 0x7d140b is therefore a TLS get-or-create accessor of the object, not the constructor of the private table. Verdict H1.

Fakes: 0x87c7a9 has zero exact operand hits and 0x7d140c has zero direct call xrefs.

## PE byte anchors

- 0x7d0a20 off 0x3d0a20: 558bec57568b750c
- 0x7d0a48 off 0x3d0a48: c1e90283e20383f9
- 0x7d0a53 off 0x3d0a53: f3a5ff2495680b7d
- 0x7d0afc off 0x3d0afc: 5f0b7d004c0b7d00
- 0x7d48a0 off 0x3d48a0: 8946500f84b90000
- 0x7d48af off 0x3d48af: 5750e86ac1ffff83
- 0x7d48b0 off 0x3d48b0: 50e86ac1ffff83c4
- 0x7d48b1 off 0x3d48b1: e86ac1ffff83c40c
- 0x7d4881 off 0x3d4881: e885cbffff8bf0bf
- 0x7d4888 off 0x3d4888: bf20cb8700397e50
- 0x7d140b off 0x3d140b: 5657ff1500127e00
- 0x7d1413 off 0x3d1413: ff35a8c787008bf8
- 0x7d141b off 0x3d141b: ff15b8127e008bf0
- 0x7d143f off 0x3d143f: ff15ac127e0085c0
- 0x7d1450 off 0x3d1450: ff15d0117e00834e
- 0x7d1467 off 0x3d1467: ff15b4127e008bc6
- 0x7d1472 off 0x3d1472: a1a8c7870083f8ff
- 0x7d14ed off 0x3d14ed: 3d20cb8700740750
- 0x7d13fc off 0x3d13fc: c7405020cb8700c7
- 0x7d0a52 off 0x3d0a52: 29 (interior byte of the jb at 0x7d0a51)
All code anchors match the TSV byte column with zero failures.

## Controls and task accounting

- POS-A1 rep movsd at 0x7d0a53 with PE f3a5: PASS.
- POS-A2 call row 0x7d48b1 to 0x7d0a20 with correct push window: PASS.
- NEG-A fake 0x7d0a21 zero xrefs, interior 0x7d0a52 not f3a5: PASS.
- POS-B1 push of 0x87c7a8 at 0x7d1413: PASS.
- POS-B2 call row 0x7d4881 to 0x7d140b and store row 0x7d48a0: PASS.
- NEG-B fake 0x87c7a9 zero hits, fake 0x7d140c zero xrefs: PASS.
- Task 1863, free executor, succeeded, 13 turns, 2.73 min, no overtime, verdict H1.
- Task 1864, free executor, succeeded, 18 turns, 7.65 min, no overtime, verdict H1.
- Task 1865, free auditor, failed with error_max_turns, 61 turns, 8.2 min against an 8.0 min budget, OVERTIME flagged, empty wait result. It left _r313/audit/AUDIT.md, but its verdict labels were internally inverted: POS-B1 was marked FAIL while listing the matching push at 0x7d1413, A2 and B2 were marked REFUTED while listing evidence that satisfies them, and OVERALL said all PASS=NO together with H1 supported for both cards. Lead rule-D in _r313/lead/ruleD_recompute.txt is authoritative: all seven controls PASS and all four claims H1.

## Scope

No gamemd.exe launch, no Win32 or DirectDraw injection, no runtime values, no whole-text detail disassembly, no orphan process, no gate or FACT_INDEX change, and no dynamic reachability claim. Evidence scripts and text deliverables are LF only and free of backticks.
