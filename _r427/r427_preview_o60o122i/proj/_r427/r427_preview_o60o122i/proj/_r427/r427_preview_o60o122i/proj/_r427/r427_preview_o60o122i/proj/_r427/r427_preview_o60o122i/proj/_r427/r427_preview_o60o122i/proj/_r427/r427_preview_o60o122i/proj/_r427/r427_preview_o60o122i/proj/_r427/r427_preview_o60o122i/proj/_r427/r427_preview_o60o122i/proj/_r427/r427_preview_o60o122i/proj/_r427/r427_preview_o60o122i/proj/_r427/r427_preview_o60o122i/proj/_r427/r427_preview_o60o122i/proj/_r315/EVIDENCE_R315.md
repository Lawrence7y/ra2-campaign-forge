# R315 Static Evidence: 12-byte record schema and the second TLS lookup consumer

All numbers below are from decoded TSV rows and bounded PE byte reads. No game launch, no whole-text detail disassembly, no runtime values, no gate or FACT_INDEX change. Lead rule-D reproduced every number in _r315/lead/ruleD_recompute.txt before adopting any executor or auditor claim.

## Questions and distinguishing observations

Q1: resolve the schema of the 12-byte records scanned by 0x7d4b92, including the count source, the table-base argument, the key field and the return value. Distinguishing observation: the strict body must show the base register derivation, the loop bound and the exact field compared, and both call sites must pass the private table as base with the lookup key as the second argument.

Q2: identify the enclosing function of the second 0x7d4b92 call site at 0x7d4a7b and establish how it obtains the TLS object and why it pushes [esi+0x50]. Distinguishing observation: the strict body must show its own call to 0x7d140b, esi derived from the returned object, and the push of [esi+0x50] before the 0x7d4b92 call.

## Corpus anchors and integrity

- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 physical rows, CR bytes 0.
- ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
- out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.
All three hashes, the row count, exact-token counts, direct-call xref counts, strict-body row counts and PE anchors were reproduced independently by lead rule-D.

## Q1 verdict H1: 12-byte records with key at +4, secondary callback at +8, count at 0x87cba4

The strict body of 0x7d4b92 is 25 rows from 0x7d4b92 to ret at 0x7d4bce. Its decoded rows establish the schema:

- 0x7d4b92 8b542408 mov edx, [esp+8] loads the first-pushed argument, the table base.
- 0x7d4b96 8b0da4cb8700 mov ecx, [0x87cba4] loads the record count.
- 0x7d4b9c push esi; 0x7d4b9d 8b742408 mov esi, [esp+8] loads entry [esp+4], the second-pushed argument, the lookup key.
- 0x7d4ba1 397204 cmp [edx+4], esi checks the first record before entering the loop.
- 0x7d4ba9 8d3c49 lea edi, [ecx+ecx*2]; 0x7d4bac 8d3cba lea edi, [edx+edi*4] computes base + 12*count as a one-past-end pointer.
- 0x7d4baf add eax, 0xc advances one record; 0x7d4bb2 cmp eax, edi and 0x7d4bb4 jae terminate at the bound.
- 0x7d4bb6 and 0x7d4bc5 397004 cmp [eax+4], esi repeat the key test inside the loop and at the tail.
- On hit, 0x7d4bc8 je 0x7d4bcc leaves eax as the matched record pointer, returned after pop edi, pop esi, ret. On miss, 0x7d4bca 33c0 xor eax, eax returns zero.

Field +4 is read at 0x7d4ba1, 0x7d4bb6 and 0x7d4bc5. Fields +0 and +8 are never touched inside the strict body, and no strict-body row writes to any record. The body is a pure read-only lookup.

Both call sites use the same expression as the first-pushed base and the key as the second-pushed argument: 0x7d48b9 push [esi+0x50] and 0x7d48bc push ebx before 0x7d48bd call 0x7d4b92; 0x7d4a75 push [esi+0x50] and 0x7d4a78 push [ebp+8] before 0x7d4a7b call 0x7d4b92. Under the push-order naming used by the card the base is argument one; under ABI positional numbering it is the second parameter and the key is [esp+4]. All derivations above use measured stack offsets, so the naming is unambiguous.

The consumer side identifies field +8 as a callback pointer. At the first call site 0x7d48db mov [eax+8], ecx writes field +8 of the matched record. At the second call site 0x7d4a80 mov edi, eax, 0x7d4a83 add edi, 8 and 0x7d4a87 mov ebx, [edi] read field +8; 0x7d4b61 call ebx and 0x7d4b6a call ebx then invoke it with one or two stack arguments. Field +0 is not read by either lookup consumer.

A sibling lookup at 0x7d5a2e has a 25-row strict body with the same count at 0x87cba4, the same ecx*3 and 12-byte stride, and the same return convention, but compares field +0 at 0x7d5a3d, 0x7d5a51 and 0x7d5a5f. Its single call site 0x7d5903 obtains esi from 0x7d58f6 call 0x7d140b, pushes [esi+0x50] and [ebp+8] identically. This is a second key column over the same 12-byte record layout, not a different table format.

Controls: POS-A1 PASS on 0x7d4b96 reading [0x87cba4]; POS-A2 PASS on 0x7d4bb6 and 0x7d4bc5 comparing [eax+4] with the key and 0x7d4ba9/0x7d4bac computing the 12-byte bound; NEG-A1 PASS on zero direct call xrefs to fake 0x7d4b93; NEG-A2 PASS on zero strict-body memory write rows.

## Q2 verdict H1: separate 138-row TLS consumer at 0x7d4a10

The card named the second call site region by 0x7d4a0e, but the measured bytes show 0x7d4a0e 04 and 0x7d4a0f 00 are the trailing immediate operands of the preceding ret 4 at 0x7d4a0d. The nearest earlier ret row is 0x7d4a0d, so the derived start is 0x7d4a0e and the first decoded row of the consumer is 0x7d4a10. All strict-body counts and controls below use 0x7d4a10 as the first decoded row and 0x7d4b91 as the first ret; fake start 0x7d4a0f has zero direct call xrefs.

The enclosing function of 0x7d4a7b has its strict body from 0x7d4a10 to the first ret at 0x7d4b91 and contains 138 decoded rows. The body contains its own 0x7d4a6e call 0x7d140b, 0x7d4a73 mov esi, eax, and 0x7d4a75 push [esi+0x50] before 0x7d4a7b call 0x7d4b92. It is a separate body from 0x7d482c, whose first ret is 0x7d4974 and whose 105-row strict body ends well before 0x7d4a7b.

The function is a small dispatcher over [ebp+8] with cases leading to three global addresses 0xb782dc, 0xb782e0, 0xb782e4 and 0xb782e8, and to the TLS-object lookup path. After the lookup it adds 8 to the returned record to obtain the callback and invokes it. No direct call xrefs to 0x7d4a0e and no exact-token rows containing 0x7d4a0e were found by the published predicate, so entry remains unestablished; this does not affect the static body identity.

Controls: POS-B1 PASS on 0x7d4a6e call 0x7d140b inside the 0x7d4a10 strict body; POS-B2 PASS on 0x7d4a75 push [esi+0x50] before 0x7d4a7b inside the same body; NEG-B1 PASS on zero direct calls to fake 0x7d4a0f; NEG-B2 PASS on zero rows at 0x7d4a7b inside the 0x7d482c strict body ending 0x7d4974.

## Exact-token table-global rows

Eight decoded rows in the whole TSV contain the exact tokens 0x87cba4, 0x87cba0 or 0x87cb20:

- 0x7d13fc mov [eax+0x50], 0x87cb20
- 0x7d14ed cmp eax, 0x87cb20
- 0x7d4888 mov edi, 0x87cb20
- 0x7d4892 push [0x87cba0]
- 0x7d48a9 push [0x87cba0]
- 0x7d48de mov ecx, [0x87cba4]
- 0x7d4b96 mov ecx, [0x87cba4]
- 0x7d5a32 mov ecx, [0x87cba4]

Direct call xrefs: 0x7d4b92 has exactly two, 0x7d48bd and 0x7d4a7b; 0x7d5a2e has exactly one, 0x7d5903; fake 0x7d4b93 and fake 0x7d4a0f have zero.

## PE byte anchors

- 0x7d4b92 off 0x3d4b92 8b5424088b0da4cb
- 0x7d4b96 off 0x3d4b96 8b0da4cb8700568b
- 0x7d4ba9 off 0x3d4ba9 8d3c498d3cba83c0
- 0x7d4bbb off 0x3d4bbb 8d0c498d0c8a3bc1
- 0x7d4bce off 0x3d4bce c3e837c8ffff83c0
- 0x7d48bd off 0x3d48bd e8d00200005985c0
- 0x7d4a7b off 0x3d4a7b e8120100008bf859
- 0x7d4a0e off 0x3d4a0e 0400558bec83ec0c
- 0x7d4a6e off 0x3d4a6e e898c9ffff8bf0ff
- 0x7d4a75 off 0x3d4a75 ff7650ff7508e812
- 0x7d482c off 0x3d482c 558bec53568b750c
- 0x7d4974 off 0x3d4974 c38b3de082b70089
- 0x7d140b off 0x3d140b 5657ff1500127e00
- 0x87cba4 off 0x47cba4 0a00000002000000

All code anchors match the TSV bytes column with zero failures. The .data anchor at 0x87cba4 has no TSV row; its on-disk dword is 0x0000000a.

## Task and control accounting

Free executor 1871, 8 turns, 5.03 min, no overtime, delivered _r315/cardA with Q1 H1. Free executor 1872, 12 turns, 1.75 min, no overtime, delivered _r315/cardB with Q2 H1. Free auditor 1873, 23 turns, 10.32 min, OVERTIME against the 8.0 min budget, wrote _r315/audit with Q1 H1, Q2 H1 and all eight controls PASS. Its one refutation is formatting only: _r315/cardA/result.txt lacks the card-mandated VERDICT line, though SUMMARY_A.md contains it. Lead rule-D reproduced the three hashes, 1392706 rows, all exact-token counts, all direct-call xrefs, strict-body row counts 25, 138, 105 and 25, 14 PE anchors and all eight controls.

## Scope

No gamemd.exe launch, no Win32 or DirectDraw injection, no runtime values, no whole-text detail disassembly, no orphan process, no gate or FACT_INDEX change and no dynamic reachability claim. No claim is made about runtime count values, table ownership or dynamic call traces. Deliverables are LF only and free of backticks.
