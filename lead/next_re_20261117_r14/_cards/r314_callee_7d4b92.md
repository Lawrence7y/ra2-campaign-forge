# R314 Card B Executor: role of 0x7d4b92 in the copy-on-write chain

Role: executor, family hy4, model work/cn:hy4flash-free. Static only, no game launch, no Win32 or DirectDraw injection, no runtime values. Requested 80 turns, deliver as soon as reproducible evidence exists.

One-command evidence discipline: write ONE Python script _r314/cardB/evidence.py and run it ONCE to emit _r314/cardB/result.txt and _r314/cardB/SUMMARY_B.md in a single invocation. The script must stream _r281_lead/insn.tsv once with bounded memory and use pefile only for bounded reads at named anchors. Do not enable md.detail on the whole text and do not hold huge disassembly lists in memory.

Corpus integrity: verify sha256 of _r281_lead/insn.tsv against 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, ra2bench/gamemd.exe against 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, and out/reverse/symbols.json against 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688. Report the physical row count of the TSV. The TSV has four columns per row with no header: address, bytes, mnemonic, operands.

Published predicates: a strict function body is decoded rows from a function start through its first ret inclusive; a direct call xref to X is a row with mnemonic call and operand exactly 0xX; an enclosing function start is the nearest earlier ret row plus one, or the section start if none exists; an exact-token hit for a literal address is a row whose operands field contains the exact hex token, not a substring.

For every named address compute the file offset from the ra2bench/gamemd.exe section table with pefile, read 8 bytes, and state whether they match the TSV bytes column at that address. Do not read or disassemble beyond the named bodies and anchors.

Question Q2: in the 0x7d482c copy-on-write chain, 0x7d4b92 is called at 0x7d48bd and 0x7d4a7b. Does 0x7d4b92 operate on the private +0x50 table or on the copied old shared table, rather than being an unrelated helper? Distinguishing observation: the strict body of 0x7d4b92 must contain decoded operand rows that read a field at +0x50 from an object, or take the copied table as an argument, and both call sites must lie inside the strict body of 0x7d482c with register or stack values traceable to the new or old table. If the body has no +0x50 access and neither call site has an argument derived from the copy chain, the hypothesis is refuted.

Report, with full decoded rows including bytes: the complete strict body of 0x7d4b92 through its first ret, with every memory operand, every call row and every argument-setup row; the complete set of direct call xrefs to 0x7d4b92 in the whole TSV, each with its enclosing function start; the window 0x7d48a0 to 0x7d48d0 and the window 0x7d4a60 to 0x7d4a90 in the 0x7d482c strict body, showing both call sites and all argument setup rows between the allocator store at 0x7d48a0 and each call; every exact-token row in the whole TSV whose operands contain 0x87cb20 or 0x87cba0 inside the 0x7d482c strict body, and whether any such token appears inside the 0x7d4b92 strict body; and for each call site the nearest preceding rows that define the argument register or stack slot, with an explicit statement whether the value traces to the new private table in eax at 0x7d48a0 or the old shared table in edi at 0x7d4888.

PE anchors: 0x7d4b92, 0x7d48bd, 0x7d4a7b, 0x7d48a0, 0x7d4888, 0x7d48af, 0x7d48b1.

Controls: POS-B1 at least one decoded row in the 0x7d4b92 strict body has an operand with +0x50, or an argument row at a call site traces to the new table stored at 0x7d48a0; POS-B2 both call rows 0x7d48bd and 0x7d4a7b have operand 0x7d4b92 and lie inside the 0x7d482c strict body; NEG-B1 a fake target 0x7d4b93 has zero direct call xrefs; NEG-B2 the 0x7d4b92 strict body contains no store to the global 0x87cb20 and no store to [esi+0x50].

Verdict H1: 0x7d4b92 is linked to the private or copied table by the stated operand or argument evidence at both call sites. Verdict H2: the body and call sites do not establish that link and 0x7d4b92 must remain an unrelated helper.

Verdict format: H1 means the hypothesis stated in the question is supported by static bytes and decoded rows; H2 means it is not established and the alternative interpretation remains. State every control as PASS or FAIL with the exact row or byte that justifies it. Include VERDICT, all three hashes, physical row count, every requested row, PE anchors, controls, and an explicit list of what the evidence does not establish.

All deliverables LF only, zero CR, zero backticks. Do not modify four-piece files, gates, FACT_INDEX, or other agents outputs. Do not use dynamic values or guess addresses that are not measured.
