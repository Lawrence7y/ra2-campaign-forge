# R293T Card A - hy4flash-free - exec - 80 turns

Static-only task on t628. Never start gamemd.exe. Never inspect harness source, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Write no backticks anywhere in scripts or evidence files. Write only under /home/t628/projects/ra2-campaign-forge/_r293/r293t/cardA. Use ONE Python command that emits all evidence, statistics, positive and negative controls, and self-checks in one single pass. Request 80 turns and deliver as soon as the result is reproducible.

Question: Inside gamemd.exe, in the function containing the strict +0x38 vptr-form site at 0x490556, what is the exact structure of the cleanup loop spanning roughly 0x4904a6 to 0x4908c8 (57 relaxed-form sites in the prior round)? Specifically: what field displacements are read or written, what is the element step, which indirect calls through register displacement are made, and which object family (allocation size, constructor/destructor call targets, vtable immediates) do those operations belong to?

Discriminating observations: full instruction listing of the containing function from measured entry to first ret; a census of all memory operands [reg+disp] grouped by displacement with counts and example addresses; the loop back-edge targets and the induction variable updates showing element step; every call instruction inside the loop with its target (direct or indirect); any immediate matching a symbols.json vtable_va anywhere in the function; any push immediate that matches a known allocation size. If the loop can be tied to a constructor or destructor of a class named in symbols.json, say so with the exact vtable_va and class name; otherwise state statically undecidable.

Inputs: _r281_lead/insn.tsv, out/reverse/symbols.json, ra2bench/gamemd.exe. Verify expected EXE sha256 is 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. Compute raw PE bytes independently for each quoted address. Never trust prior-round conclusions without measuring them. Use md.disasm_lite for any wide scan; open capstone detail only on individual hit addresses, never across the whole .text segment. Never materialize a 4MB md.detail=True disassembly. If a broad scan is needed, stream in chunks no larger than 64KB and release objects.

Output: cardA.py and cardA.txt under the cardA directory. cardA.txt must contain:

E1 EXE SHA256, image base, insn.tsv row count, ascending address assertion, symbols.json class count and vtable_va count, expected-hash confirmation.

E2 Containing function boundary for 0x490556: nearest preceding ret plus alignment nops to entry, first ret after the site, total instruction count. Quote the bytes at entry and at the boundary ret.

E3 Full instruction listing of that function with address, bytes, mnemonic, operands, limited to at most 700 lines. If the function exceeds 700 instructions, emit the full listing to a separate file cardA_full.txt and emit here the first 40, last 40, and every instruction inside 0x4904a6..0x4908c8.

E4 Displacement census: for all memory operands with a constant displacement inside the function, group by displacement value and give count, access width if derivable from the mnemonic, and three example addresses. Highlight displacement 0x38 separately.

E5 Loop structure: identify each backward jump inside 0x4904a6..0x4908c8 with address, target, and the induction variable increments between target and jump. State the element step in bytes with the exact instruction bytes that produce it.

E6 Calls inside the loop: list every call with address, bytes, direct target or register operand. For direct targets, resolve against symbols.json to a function or class name if available. For indirect calls through [reg+disp], report the displacement and the register.

E7 Class evidence: list every immediate in this function matching a symbols.json vtable_va (normalize leading zeros by int value), every store to displacement 0 of a register, and every push immediate in the range 0x10..0x2000 that could be an allocation size. Report matching class names. Do not claim a class identity if no vtable immediate is present.

E8 Positive controls: raw bytes at 0x490556 equal 8b4e38; raw bytes at 0x5d5d59 equal 8b4e38; symbols.json contains a vtable_va whose int value is 0x7eed20; TSV row count matches prior rounds (1392706). Negative controls: zero stores of 0x7eed20 in the 0x490490 function; zero direct calls to 0x5d86d0 in this function unless quoted; the byte at 0x4904a5 is not the start of an instruction boundary unless proven by the TSV.

E9 Conclusion: state which claims are statically confirmed and which are undecidable without runtime. Do not assert heap addresses or runtime dynamic types.

Add a SELF-CHECK section with at least 20 PASS or FAIL lines computed from measured data. All files LF only, zero CR, zero backticks. After writing the two files, run cardA.py once, report its PASS and FAIL counts in the final response.
