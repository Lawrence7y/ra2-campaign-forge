# R315 Card B Executor: enclosing function of 0x7d4a7b

Role: executor, family hy4, model work/cn:hy4flash-free. Static only, no game launch, no Win32 or DirectDraw injection, no runtime values. Requested 80 turns, deliver as soon as reproducible evidence exists.

One-command evidence discipline: write ONE Python script _r315/cardB/evidence.py and run it ONCE to emit _r315/cardB/result.txt and _r315/cardB/SUMMARY_B.md in a single invocation. The script must stream _r281_lead/insn.tsv once with bounded memory and use pefile only for bounded reads at named anchors. Do not enable md.detail on the whole text and do not hold huge disassembly lists in memory.

Corpus integrity: verify sha256 of _r281_lead/insn.tsv against 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, ra2bench/gamemd.exe against 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, and out/reverse/symbols.json against 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688. Report the physical row count of the TSV. The TSV has four columns per row with no header: address, bytes, mnemonic, operands.

Published predicates: a strict function body is decoded rows from a function start through its first ret inclusive; a direct call xref to X is a row with mnemonic call and operand exactly 0xX; an enclosing function start is the nearest earlier ret row plus one, or the section start if none exists; an exact-token hit for a literal address is a row whose operands field contains the exact hex token, not a substring.

Question Q2: identify the enclosing function of the second 0x7d4b92 call site at 0x7d4a7b, starting at 0x7d4a0e, and establish how it obtains the TLS object and why it pushes [esi+0x50] as the table argument, given that 0x7d4a7b lies outside the 0x7d482c strict body ending at 0x7d4974. Distinguishing observation: the strict body of 0x7d4a0e must show its own call to the TLS accessor 0x7d140b, the derivation of esi from the returned object, the push of [esi+0x50] immediately before the 0x7d4b92 call, and a clear first ret. If the body has no 0x7d140b call or the push does not come from that object, the hypothesis is refuted.

Report, with full decoded rows including bytes: the complete strict body of 0x7d4a0e through its first ret, every row in that body that calls 0x7d140b, every row that reads or writes [esi+0x50], the complete argument-setup window 0x7d4a60 to 0x7d4a85, and the first-ret address and row count of the body. Also report all direct call xrefs to 0x7d4a0e in the whole TSV with their enclosing function starts, and all exact-token rows in the whole TSV whose operands contain 0x7d4a0e. Compare with 0x7d482c: report the strict-body first-ret address, whether it contains a call to 0x7d140b, and whether it contains the 0x7d4a7b call row. State whether 0x7d4a0e and 0x7d482c are separate strict bodies under the published predicate.

PE anchors: 0x7d4a0e, 0x7d4a6e, 0x7d4a75, 0x7d4a7b, 0x7d482c, 0x7d4974, 0x7d140b, 0x87cb20.

Controls: POS-B1 the strict body of 0x7d4a0e contains a decoded call row to 0x7d140b; POS-B2 the strict body contains a decoded row pushing dword ptr [esi+0x50] before 0x7d4a7b; NEG-B1 a fake start 0x7d4a0f has zero exact-token call xrefs; NEG-B2 the 0x7d482c strict body ending at 0x7d4974 contains zero rows with address 0x7d4a7b.

Verdict H1: 0x7d4a0e has its own TLS-object acquisition and pushes [esi+0x50] from that object before calling 0x7d4b92, forming a separate copy-on-write-style consumer. Verdict H2: at least one of these links is absent or contradicted.

Verdict format: H1 means the hypothesis stated in the question is supported by static bytes and decoded rows; H2 means it is not established and the alternative interpretation remains. State every control as PASS or FAIL with the exact row or byte that justifies it. Include VERDICT, all three hashes, physical row count, every requested row, PE anchors, controls, and an explicit list of what the evidence does not establish.

All deliverables LF only, zero CR, zero backticks. Do not modify four-piece files, gates, FACT_INDEX, or other agents outputs. Do not use dynamic values or guess addresses that are not measured.
