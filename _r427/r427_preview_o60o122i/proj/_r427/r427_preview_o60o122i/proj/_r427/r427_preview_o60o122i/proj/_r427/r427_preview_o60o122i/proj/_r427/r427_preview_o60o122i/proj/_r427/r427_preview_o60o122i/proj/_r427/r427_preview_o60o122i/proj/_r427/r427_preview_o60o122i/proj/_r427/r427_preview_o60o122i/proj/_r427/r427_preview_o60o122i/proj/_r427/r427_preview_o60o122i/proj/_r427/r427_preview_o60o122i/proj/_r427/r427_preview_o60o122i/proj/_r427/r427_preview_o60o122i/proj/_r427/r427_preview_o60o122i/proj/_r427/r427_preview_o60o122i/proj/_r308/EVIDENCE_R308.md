# R308 Static Evidence: accessor callers and field +0x10 writers

Round: R308 (lead disk state authoritative; template text says R300). All numbers below were measured, not estimated.

## Questions and distinguishing observations

Q1: who calls the object-to-array accessor wrappers 0x7cb416, 0x7cb428, 0x7cb44b and 0x7cb47a, and is there a static data-flow link from the 0xb78bc4 object table to the 0x87c2a8 companion array? Distinguishing observation: direct call rows in the decoded TSV plus strict caller bodies showing the argument source.

Q2: what writes target field +0x10 of the 0x20-byte objects published through 0xb78bc4, and does one value pattern dominate? Distinguishing observation: disp-0x10 writable memory destinations with demonstrable object-pointer provenance, plus value categories.

## Corpus anchors (reproduced by lead and all three agents)

- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows.
- ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000.
- out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

PE byte anchors, computed from the section table with RVA = VA - image base:
- 0x7cb416 file offset 0x3cb416, bytes e8da25000059c383c02050ff15e8117e
- 0x7cb428 file offset 0x3cb428, bytes 8b44240483f8147d0b83c01c50e8bb25
- 0x7cb44b file offset 0x3cb44b, bytes 8b442404b950bf87003bc172173db0c1
- 0x7cb47a file offset 0x3cb47a, bytes 8b44240483f8147d0b83c01c50e8ca25
- 0x7cb44f file offset 0x3cb44f, bytes b950bf87003bc172173db0c187007710
- 0x87bf50 file offset 0x47bf50, bytes e08bb70000000000e08bb70001010000
- 0x87c2a8 file offset 0x47c2a8, bytes 000000003882b7000000000000000000

## Q1 verdict H1, with lead rule-D recomputation

Lead one-pass TSV census found 22 direct call rows to the four wrappers: 0x7cb416 has 0 direct callers because it is the wrapper entry itself, 0x7cb428 has 4, 0x7cb44b has 14, 0x7cb47a has 4. The six sites with a direct 0xb78bc4 table-slot load in the strict caller body are 0x7cb28b, 0x7cb2db, 0x7d2dd7, 0x7d2def, 0x7d57b5 and 0x7d57e1. Representative bytes: 7cb277 a1c48bb700 mov eax, dword ptr [0xb78bc4]; 7cb27c 8b04b0 mov eax, dword ptr [eax + esi*4]; 7cb289 push eax; 7cb28b call 0x7cb428. This is a static data-flow link from the published object-address table into the accessor wrappers and hence into the 0x87c2a8 companion array.

Card A executor verdict H1 from 22 call sites: histogram b78bc4_deref 6, constant 2, other_global_or_register 9, stack_parameter 5. Auditor Q1 verdict H1 with a broader link predicate of 8 object-derived pushes; its two extra literal 0x87bf70 cases are a predicate difference, not a disagreement on the six table-load sites. Lead rule-D recomputation of all eight auditor-cited sites is in lead/ruleD_q1_recompute.txt: the six table sites reproduce, 0x7cb142 pushes a literal 0x87bf70, and 0x7cb18d pushes an esi that comes from call 0x7d2c0c rather than an object literal. The auditor's own note reduces its AGREE claim accordingly, and the lead records the exact source of every site.

Conclusion: Q1 H1 is accepted. The core claim rests on six sites that all three sources identify and the lead independently reproduces from raw bytes.

## Q2 verdict H2 under the strict provenance predicate

Card B executor verdict H2. Of 2002 disp-0x10 writable memory destinations with plausible base registers, exactly one is provably based on an object pointer from the 0xb78bc4 publication table:

0x7d2e4e 834f10ff or dword ptr [edi + 0x10], 0xffffffff

Lead rule-D recomputation of the surrounding bytes:
7d2e42 a1c48bb700 mov eax, dword ptr [0xb78bc4]
7d2e47 8b3c06 mov edi, dword ptr [esi + eax]
7d2e4a 3bfb cmp edi, ebx
7d2e4c 7412 je 0x7d2e60
7d2e4e 834f10ff or dword ptr [edi + 0x10], 0xffffffff
7d2e52 895f04 mov dword ptr [edi + 4], ebx
7d2e55 895f0c mov dword ptr [edi + 0xc], ebx
7d2e58 895f08 mov dword ptr [edi + 8], ebx
7d2e5b 891f mov dword ptr [edi], ebx
7d2e5d 895f1c mov dword ptr [edi + 0x1c], ebx

The immediate 0xffffffff is consistent with a clear or no-target marker in a reset sequence, but one observation cannot establish a dominant pattern. Card B H1 threshold was ATTRIBUTABLE at least 3 and the dominant category at least two thirds; with ATTRIBUTABLE 1 the strict verdict is H2.

The auditor's Q2 verdict H1 is NOT accepted at the same evidence standard. Its backward-taint closure attributes 442 writes with histogram call_derived 313, immediate 74, register_unclassified 55, while Card B's strict predicate attributes 1. The lead's own narrow same-basic-block table-taint predicate found 0 writes. Three different attribution predicates produce three different counts, so no single field meaning is established statically. The auditor itself marks the comparison with Card B as UNVERIFIED because SUMMARY_B.md was not visible in its corpus at that time; the file exists in the canonical directory and is checked here. The divergence is recorded as a predicate artifact, not used to claim a refutation.

Conclusion: Q2 H2 is accepted. The single demonstrable write is recorded as a fact; the broader 442-write closure is retained as audit evidence with its predicate stated.

## Controls

- Positive Q1: all four wrapper bodies reconstructed; each contains the known direct call to 0x7cd9f5 or 0x7cda56.
- Negative Q1: fake wrapper 0x7cb417 produced zero direct call rows in the same pass.
- Positive Q2: table publication loop 0x7cb397 through 0x7cb3ab found with 20 iterations ending at 0x87c1d0.
- Negative Q2: 116 displacement-0x11 writes kept in a separate branch and excluded from the 0x10 histogram.
- All three corpus hashes reproduced by lead, executors and auditor.
- PE E8 targets and disp-0x10 write bytes match TSV bytes at computed file offsets.
- Lead rule-D files: lead_recompute.txt, pe_anchors.txt, ruleD_q1_recompute.txt, ruleD_q2_recompute.txt.

## Subagents and authoritative turn counts

- 1843, free HY4 executor Card A, 22 turns, 2.8 min, no OVERTIME. Deliverables in _r308/cardA/: evidence.py, result.txt 646 lines, SUMMARY_A.md. Verdict H1.
- 1844, free HY4 executor Card B, 55 turns, 16.95 min, OVERTIME 16.95 min versus 8.0 min budget. Deliverables in _r308/cardB/: evidence.py, result.txt 2103 lines, SUMMARY_B.md. Verdict H2.
- 1845, free HY4 auditor, 34 turns, 9.03 min, OVERTIME 9.03 min versus 8.0 min budget. Deliverables in _r308/audit/: audit.py, audit_out.txt 2461 lines, AUDIT.md. Q1 H1 AGREE, Q2 H1 UNVERIFIED. Self-reported turn numbers in the agent text differ from these authoritative wait values; the wait values are used here.

## Scope

No gamemd.exe launch, no whole-text detail disassembly, no dynamic values inferred, no gate or FACT_INDEX modification, no orphan process. All artifact files are LF only with zero CR and zero backticks.
