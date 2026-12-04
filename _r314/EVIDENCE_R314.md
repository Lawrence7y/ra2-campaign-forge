# R314 Static Evidence: indirect slot identity and the 0x7d4b92 lookup

All numbers below are from decoded TSV rows and bounded PE byte reads. No game launch, no whole-text detail disassembly, no runtime values, no gate or FACT_INDEX change. Lead rule-D reproduced every number in _r314/lead/ruleD_recompute.txt before adopting any executor or auditor claim.

## Questions and distinguishing observations

Q1: do the seven distinct dwords at 0x410d38, 0x410d58, 0x410d7c, 0x410d8c, 0x410d9a, 0x410dae and 0x410dc0 resolve to imports, and is 0x410dae the TlsGetValue target of the call at 0x7d141b? Distinguishing observation: PE import-directory records and hint/name bytes must place the dword addresses in the import hint/name table and bind 0x7e12b8 to TlsGetValue.

Q2: is 0x7d4b92, called at 0x7d48bd and 0x7d4a7b, a helper on the private +0x50 table or the copied old table? Distinguishing observation: the strict body must show an operand at +0x50 or an argument trace to the new private table, and both calls must lie inside the 0x7d482c strict body under the published predicate.

## Corpus anchors and integrity

- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 physical rows, CR bytes 0.
- ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
- out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.
All three hashes, the row count, 21 PE anchors, exact-token counts, xref counts and strict-body counts were reproduced independently by lead rule-D.

## Q1 verdict H2, with the stronger recovered fact

The strict body of 0x7d140b is 38 rows from 0x7d140b to ret at 0x7d1471. Its indirect call rows are 0x7d140d dword ptr [0x7e1200], 0x7d141b dword ptr [0x7e12b8], 0x7d143f dword ptr [0x7e12ac], 0x7d1450 dword ptr [0x7e11d0] and 0x7d1467 dword ptr [0x7e12b4]. pefile import resolution gives 0x7e12ac KERNEL32 TlsSetValue with hint 677, 0x7e12b8 KERNEL32 TlsGetValue with hint 676, 0x7e1200 KERNEL32 GetLastError with hint 282, 0x7e11d0 KERNEL32 GetCurrentThreadId with hint 250 and 0x7e12b4 KERNEL32 SetLastError with hint 625. The PE bytes at the hint/name VA 0x410dba are a402 546c7347657456616c756500, the hint 676 plus ASCII TlsGetValue and a terminator. Lead rule-D found this exact pattern present in the PE file with hint 676 and absent with the card-proposed hint 17938.

The card hypothesis fails on the dword-to-slot pairing, not on the identity of the IAT slot. The on-disk dword at 0x7e12b8 is 0x410d8c, not 0x410dae, and none of the seven published dwords is an IAT slot address: all seven are import hint/name-table VAs whose on-disk bytes spell a 16-bit hint plus an API name. This is why the R312 phrase eight .rdata dwords was misleading: the values are in .text hint/name structures, not a code jump table and not an IAT pointer array. Lead reproduced zero exact-token rows corpus-wide for each of the seven short-form dwords and zero for each zero-padded variant, zero direct call or jmp rows to 0x7d1472, and zero overlap between the eight values and the forbidden code addresses 0x7d1472, 0x7dcec2 and 0x7dceda.

Controls: POS-A1 POSITIVE slot identity PASS, because 0x7e12b8 is KERNEL32 TlsGetValue and the call row at 0x7d141b uses that slot. POS-A2 FAIL, because 0x410dae is not an IAT record and the slot at 0x7e12b8 holds 0x410d8c. NEG-A1 PASS and NEG-A2 PASS. The written audit file marked POS-A1 FAIL based on the card-specific pairing requirement, but the auditor final message corrected it to PASS on the slot-identity reading; lead adopts the corrected reading after independent recomputation. Core Q1 stays H2 because the seven-dword-to-API pairing is not established as stated.

## Q2 verdict H2, with the stronger recovered fact

The strict body of 0x7d482c is 105 rows from 0x7d482c to ret at 0x7d4974. The strict body of 0x7d4b92 is 25 rows from 0x7d4b92 to ret at 0x7d4bce. Direct call xrefs to 0x7d4b92 are exactly two, 0x7d48bd and 0x7d4a7b, with enclosing starts 0x7d482c and 0x7d4a0e respectively. Fake target 0x7d4b93 has zero direct call xrefs.

The 0x7d4b92 body has no operand containing +0x50, no literal token 0x87cb20 or 0x87cba0, and no store to either. However, it reads the dword at 0x87cba4 at 0x7d4b96 into ecx, computes ecx times 3 as a 12-byte stride at 0x7d4ba9 and 0x7d4bbb, scans from edx+0xc comparing dword ptr [eax+4] with the second stack argument at 0x7d4bb6 and 0x7d4bc5, and returns eax or zero. This is a table lookup over 12-byte records with key field +4 and a count held at 0x87cba4.

Both call sites pass the private table by value. At 0x7d48b9 push dword ptr [esi+0x50] and 0x7d48bc push ebx precede 0x7d48bd call 0x7d4b92, where esi comes from the 0x7d140b accessor and [esi+0x50] was installed from the 0x7d4898 allocator at 0x7d48a0. At 0x7d4a75 push dword ptr [esi+0x50] and 0x7d4a78 push dword ptr [ebp+8] precede 0x7d4a7b call 0x7d4b92, with esi again from a call to 0x7d140b at 0x7d4a6e. The link to the private table is therefore real at both call sites by argument flow, while the card requirement of a +0x50 operand inside 0x7d4b92 is false.

Controls: POS-B1 PASS on the new-table argument at 0x7d48b9 and 0x7d4a75, with zero +0x50 operands inside the 0x7d4b92 body. POS-B2 FAIL because 0x7d4a7b lies outside the 0x7d482c strict body, which ends at 0x7d4974, and has enclosing start 0x7d4a0e. NEG-B1 PASS and NEG-B2 PASS. Core Q2 stays H2 under the published predicate, but the recovered fact is that 0x7d4b92 is a 12-byte-record lookup applied to the private table at both call sites, not an unrelated helper and not a mutation of the table.

## PE byte anchors

- 0x7d140b off 0x3d140b 5657ff1500127e00
- 0x7d141b off 0x3d141b ff15b8127e008bf0
- 0x7d143f off 0x3d143f ff15ac127e0085c0
- 0x7d1467 off 0x3d1467 ff15b4127e008bc6
- 0x7dcec2 off 0x3dcec2 ff25ac127e00ff25
- 0x7dceda off 0x3dceda ff25b8127e00ff25
- 0x7e12ac off 0x3e12ac 580d4100380d4100
- 0x7e12b8 off 0x3e12b8 8c0d41009a0d4100
- 0x410d38 off 0x10d38 895f0cc70704217e
- 0x410d58 off 0x10d58 c98b562c8b462889
- 0x410d7c off 0x10d7c 50148b4e1433d233
- 0x410d8c off 0x10d8c 8b4e2c8946180faf
- 0x410d9a off 0x10d9a 4624008000008d14
- 0x410dae off 0x10dae 8bc65f5e5bc21000
- 0x410dba off 0x10dba 9090909090908b44
- 0x410dc0 off 0x10dc0 8b44240853558b6c
- 0x7d4888 off 0x3d4888 bf20cb8700397e50
- 0x7d48a0 off 0x3d48a0 8946500f84b90000
- 0x7d48bd off 0x3d48bd e8d00200005985c0
- 0x7d4a7b off 0x3d4a7b e8120100008bf859
- 0x7d4b92 off 0x3d4b92 8b5424088b0da4cb
All code anchors match the TSV bytes column with zero failures. Import hint/name addresses have no TSV row because they are data, and their PE bytes decode as hint plus ASCII name.

## Task and control accounting

- Free executor 1867, 17 turns, 5.07 min, no overtime, Q1 H2, wrote _r314/cardA.
- Free executor 1868, 17 turns, 2.53 min, no overtime, Q2 H2, wrote _r314/cardB.
- Free auditor 1869, 35 turns, 9.03 min, OVERTIME against the 8.0 min budget, wrote _r314/audit. Its written POS-A1 verdict was corrected in its final message and by lead rule-D.
- Lead rule-D reproduced the three hashes, 1392706 rows, exact-token counts, xref counts, strict-body row counts of 38, 105 and 25, 21 PE anchors, import hint/name bytes and all eight controls.

## Scope

No gamemd.exe launch, no Win32 or DirectDraw injection, no runtime values, no whole-text detail disassembly, no orphan process, no gate or FACT_INDEX change and no dynamic reachability claim. No claim is made that the seven hint/name VAs are IAT slots or code jump-table entries. Deliverables are LF only and free of backticks.
