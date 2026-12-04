# R315 Card A Executor: 12-byte record schema at 0x7d4b92

Role: executor, family hy4, model work/cn:hy4flash-free. Static only, no game launch, no Win32 or DirectDraw injection, no runtime values. Requested 80 turns, deliver as soon as reproducible evidence exists.

One-command evidence discipline: write ONE Python script _r315/cardA/evidence.py and run it ONCE to emit _r315/cardA/result.txt and _r315/cardA/SUMMARY_A.md in a single invocation. The script must stream _r281_lead/insn.tsv once with bounded memory and use pefile only for bounded reads at named anchors. Do not enable md.detail on the whole text and do not hold huge disassembly lists in memory.

Corpus integrity: verify sha256 of _r281_lead/insn.tsv against 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, ra2bench/gamemd.exe against 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, and out/reverse/symbols.json against 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688. Report the physical row count of the TSV. The TSV has four columns per row with no header: address, bytes, mnemonic, operands.

Published predicates: a strict function body is decoded rows from a function start through its first ret inclusive; a direct call xref to X is a row with mnemonic call and operand exactly 0xX; an enclosing function start is the nearest earlier ret row plus one, or the section start if none exists; an exact-token hit for a literal address is a row whose operands field contains the exact hex token, not a substring.

Question Q1: resolve the schema of the 12-byte records scanned by 0x7d4b92. The known facts are: the body is 25 rows from 0x7d4b92 to 0x7d4bce; it reads a count from 0x87cba4 into ecx at 0x7d4b96; it computes ecx times 3 at 0x7d4ba9 and 0x7d4bbb as a 12-byte stride; it compares dword ptr [eax+4] with the second stack argument at 0x7d4bb6 and 0x7d4bc5. Determine whether the record layout is a 12-byte entry with key at +4 and two other dword fields at +0 and +8, and whether the table base comes from the first stack argument and the count from 0x87cba4. Distinguishing observation: the complete strict body must show the exact base register derivation, the termination bound and the returned value, and the two call sites must pass the same private table as argument one with the lookup key in argument two. If any of these links is absent, say so.

Report, with full decoded rows including bytes: the complete strict body of 0x7d4b92 from 0x7d4b92 to 0x7d4bce inclusive; every decoded row in the whole TSV whose operands contain the exact tokens 0x87cba4, 0x87cba0 or 0x87cb20, with enclosing function start; the full argument-setup windows 0x7d48a0 to 0x7d48c5 and 0x7d4a60 to 0x7d4a85; and the complete set of direct call xrefs to 0x7d4b92. Explicitly derive: the base register of the scan at loop entry, the loop termination condition, the offset +4 comparison, the return value on hit and on miss, and how each call site supplies argument one and argument two. State which of fields +0, +4 and +8 are read or written anywhere in the strict body and whether any body writes to any record.

PE anchors: 0x7d4b92, 0x7d4b96, 0x7d4ba9, 0x7d4bbb, 0x7d4bce, 0x7d48bd, 0x7d4a7b, 0x87cba4.

Controls: POS-A1 the strict body has a decoded row reading dword ptr [0x87cba4]; POS-A2 the strict body has a decoded comparison of dword ptr [eax+4] with a stack argument and a 12-byte stride derived from that count; NEG-A1 fake target 0x7d4b93 has zero direct call xrefs; NEG-A2 the strict body has zero decoded write rows to any memory operand.

Verdict H1: the 12-byte record schema, the source of the count, the base argument and the key field are all established by the strict body and both call sites. Verdict H2: at least one of these links is absent or contradicted.

Verdict format: H1 means the hypothesis stated in the question is supported by static bytes and decoded rows; H2 means it is not established and the alternative interpretation remains. State every control as PASS or FAIL with the exact row or byte that justifies it. Include VERDICT, all three hashes, physical row count, every requested row, PE anchors, controls, and an explicit list of what the evidence does not establish.

All deliverables LF only, zero CR, zero backticks. Do not modify four-piece files, gates, FACT_INDEX, or other agents outputs. Do not use dynamic values or guess addresses that are not measured.
