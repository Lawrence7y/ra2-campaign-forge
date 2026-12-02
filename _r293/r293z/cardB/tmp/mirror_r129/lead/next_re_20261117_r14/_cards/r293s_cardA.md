# R293S Card A - hy4flash-free - exec - 80 turns

Static-only task on t628. Never start gamemd.exe. Never inspect harness, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Write no backticks in any script or evidence file. Write only under /home/t628/projects/ra2-campaign-forge/_r293/r293s/cardA. Use ONE Python command that emits all evidence, statistics, positive and negative controls, and self-checks in one single pass. Request 80 turns and deliver as soon as the result is reproducible.

Question: Inside gamemd.exe, for each of the three strict +0x38 vptr-form sites at 0x490556, 0x5d7f56 and 0x5f1966, what is the exact three-instruction byte sequence, the containing function boundary (nearest preceding ret plus alignment nops to entry, first ret after the site, instruction count), and the instruction that produced the seed register holding the pointer that is dereferenced?

Discriminating observations: raw bytes at each site and the two neighbours; full instruction listing of each containing function from measured entry to first ret; the register holding [reg+0x38] at the deref instruction and the last store or load into that register before the deref, with address and bytes; whether the deref is followed by an indirect call through the first dword of the pointee (as at 0x5d5d59) or by a different operation; and any vtable-immediate store within the same function that could identify the object class by symbols.json vtable_va.

Inputs: _r281_lead/insn.tsv, out/reverse/symbols.json, ra2bench/gamemd.exe. Verify expected EXE sha256 is 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. Compute raw PE bytes independently for each quoted address. Never trust prior-round conclusions without measuring them. Use md.disasm_lite for any wide scan; open capstone detail only on individual hit addresses, never across the whole .text segment. Never materialize a 4MB md.detail=True disassembly. If a broad scan is needed, stream in chunks no larger than 64KB and release objects.

Output: cardA.py and cardA.txt under the cardA directory. cardA.txt must contain:

E1 EXE SHA256, image base, section count, insn.tsv row count, ascending address assertion, symbols.json class count, expected-hash confirmation.

E2 The strict-form census repeated independently: scan the TSV once; define strict form as exactly three consecutive instructions (at addresses a, a+1step, a+2step in listing order) where instruction 1 is mov r32,[r32+0x38], instruction 2 is cmp r32,r32 or equivalent test of that register, instruction 3 is je/jne to a target, followed within eight instructions by a deref of that register ([reg]) and an indirect call through it (ff /2). Report all sites found and confirm the count is four including 0x5d5d59.

E3 For each of 0x490556, 0x5d7f56, 0x5f1966: exact raw bytes at the site and the preceding and following two instructions from TSV and PE; the containing function entry (nearest preceding ret then alignment nops), first ret after the site, and instruction count; full listing of that function with address, bytes, mnemonic, operands.

E4 For each of the three sites: trace the seed register of the [reg+0x38] load backwards within the containing function; give the last instruction that wrote that register before the load, with address, bytes, mnemonic, operands, and whether it is a store from memory, a lea, a call return value, or a callee-saved register at function entry. If the trace crosses a call boundary, say so explicitly as a statically undecidable propagation.

E5 For each containing function: list every immediate that matches a known vtable_va in symbols.json and every store to displacement 0 of any register; report the class names from symbols.json for any vtable found. Do not claim a class identity if no vtable immediate is present in the function.

E6 Positive controls: raw bytes at 0x5d5d59 equal 8b4e38; raw bytes at 0x490556, 0x5d7f56, 0x5f1966 each equal 8b4e38 or state the actual bytes; symbols.json contains 007EED20; TSV row count matches prior rounds. Negative controls: zero stores of 0x7eed20 in the 0x5d5d20 destructor window; zero vtable-immediate store to displacement 0 in the three target functions unless found and quoted.

E7 Conclusion: state which claims are statically confirmed and which are undecidable without runtime. Do not assert heap addresses or runtime dynamic types.

Add a SELF-CHECK section with at least 20 PASS or FAIL lines computed from measured data. All files LF only, zero CR, zero backticks. After writing the two files, run cardA.py once, report its PASS and FAIL counts in the final response.
