# R314 Card A Executor: IAT slot resolution for 0x7e12ac and 0x7e12b8

Role: executor, family hy4, model work/cn:hy4flash-free. Static only, no game launch, no Win32 or DirectDraw injection, no runtime values. Requested 80 turns, deliver as soon as reproducible evidence exists.

One-command evidence discipline: write ONE Python script _r314/cardA/evidence.py and run it ONCE to emit _r314/cardA/result.txt and _r314/cardA/SUMMARY_A.md in a single invocation. The script must stream _r281_lead/insn.tsv once with bounded memory and use pefile only for bounded reads at named anchors. Do not enable md.detail on the whole text and do not hold huge disassembly lists in memory.

Corpus integrity: verify sha256 of _r281_lead/insn.tsv against 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, ra2bench/gamemd.exe against 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, and out/reverse/symbols.json against 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688. Report the physical row count of the TSV. The TSV has four columns per row with no header: address, bytes, mnemonic, operands.

Published predicates: a strict function body is decoded rows from a function start through its first ret inclusive; a direct call xref to X is a row with mnemonic call and operand exactly 0xX; an enclosing function start is the nearest earlier ret row plus one, or the section start if none exists; an exact-token hit for a literal address is a row whose operands field contains the exact hex token, not a substring.

For every named address compute the file offset from the ra2bench/gamemd.exe section table with pefile, read 8 bytes, and state whether they match the TSV bytes column at that address. Do not read or disassemble beyond the named bodies and anchors.

Question Q1: the R313 accessor 0x7d140b calls through the indirect slots at 0x7e12ac and 0x7e12b8, and the eight .rdata dwords published in R312 are 0x410d38, 0x410d58, 0x410d7c, 0x410d8c, 0x410d8c, 0x410d9a, 0x410dae and 0x410dc0. Do those seven distinct dwords resolve, by PE import-table and import-by-name byte evidence, to real imported API names, and is the dword at 0x410dae paired with the TlsGetValue call row at 0x7d141b in 0x7d140b? A second question is whether the .rdata dwords are jump-table entries for 0x7d1472 or are IAT slot pointers with no static code target. Distinguishing observation: each dword must be traced through the PE import directory to a dll name and imported symbol, and all eight values must be checked against the indirect call operand 0x7d141b and the jmp dwords at 0x7dcec2 and 0x7dceda. If any dword resolves to a code address such as 0x7d1472, or if the slot at 0x7d141b does not resolve to TlsGetValue, the IAT hypothesis is refuted.

Report, with full decoded rows including bytes: the complete strict body of 0x7d140b through its first ret, with every indirect call row and its operand slot; the two indirect jmp rows at 0x7dcec2 and 0x7dceda and their enclosing function starts; every exact-token row in the whole TSV whose operands contain any of 0x410d38, 0x410d58, 0x410d7c, 0x410d8c, 0x410d9a, 0x410dae, 0x410dc0, 0x7e12ac or 0x7e12b8, with counts per token; the 8-byte PE content at each of the seven .rdata addresses 0x410d38, 0x410d58, 0x410d7c, 0x410d8c, 0x410d9a, 0x410dae, 0x410dc0 and 0x410dba; and a strict import resolution table mapping each of those dwords that lies in the PE import address table to its dll and symbol using the pefile import directory, plus the ordinal or hint entries if present.

PE anchors: 0x7d140b, 0x7d141b, 0x7d143f, 0x7d1467, 0x7dcec2, 0x7dceda, 0x410d38, 0x410d58, 0x410d7c, 0x410d8c, 0x410d9a, 0x410dae, 0x410dc0, 0x410dba.

Controls: POS-A1 the call row at 0x7d141b has operand dword ptr [0x7e12b8] and resolves to TlsGetValue; POS-A2 the PE import directory contains KERNEL32 and the symbol TlsGetValue at the slot addressed by 0x410dae; NEG-A1 no decoded row in the TSV has a direct call or jmp operand equal to 0x7d1472; NEG-A2 none of the eight .rdata dwords equals 0x7d1472 or 0x7dcec2 or 0x7dceda.

Verdict H1: all seven distinct dwords resolve to imported API names and 0x410dae is TlsGetValue for the 0x7d141b slot, with no dword a code target. Verdict H2: any dword fails import resolution, is a code address, or the 0x7d141b slot does not match TlsGetValue.

Verdict format: H1 means the hypothesis stated in the question is supported by static bytes and decoded rows; H2 means it is not established and the alternative interpretation remains. State every control as PASS or FAIL with the exact row or byte that justifies it. Include VERDICT, all three hashes, physical row count, every requested row, PE anchors, controls, and an explicit list of what the evidence does not establish.

All deliverables LF only, zero CR, zero backticks. Do not modify four-piece files, gates, FACT_INDEX, or other agents outputs. Do not use dynamic values or guess addresses that are not measured.
