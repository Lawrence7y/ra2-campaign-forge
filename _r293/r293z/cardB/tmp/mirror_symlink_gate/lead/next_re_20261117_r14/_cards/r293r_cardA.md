# R293R Card A - hy4flash-free - exec - 80 turns

Static-only task on t628. Do not start gamemd.exe. Do not inspect harness, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Do not use backticks anywhere in scripts or evidence. Write only under /home/t628/projects/ra2-campaign-forge/_r293/r293r/cardA. Use ONE Python command to emit all evidence, statistics, positive and negative controls, and self-checks in a single pass. Request 80 turns and deliver as soon as reproducible.

Question: Inside gamemd.exe, what is the function boundary and caller chain of the code at 0x5d8713 that installs the vtable 0x7eed20, and which allocation/copy call family does that constructor use?

Discriminating observations: the exact first-ret boundary of the containing function whose entry appears near 0x5d86cb; full instruction listing for that function from a measured entry to its first ret; the branch/jump paths that converge on 0x5d8713; precise references to the function entry from the whole TSV by operand text and from raw .text immediate-byte scans; the symbol at vtable 0x7eed20 and its class name; every call target inside the containing function with instruction-window push-argument classification, distinguishing the direct allocation call to 0x7c8e17 from other calls; the exact push constant in the path at 0x5d8700 and whether it is a byte count or an element count as far as static bytes show; a comparison with the sibling function that installs vtable 0x7eed40 (whose local vtable pointer is written at 0x5d86eb) and its allocation call family.

Inputs: _r281_lead/insn.tsv, out/reverse/symbols.json, ra2bench/gamemd.exe. Compute raw PE bytes independently for every quoted address. Do not rely on prior round conclusions without measuring them. Use md.disasm_lite for any wide scan; open capstone detail only on individual hit addresses, never across the whole .text segment. Never materialize a 4MB md.detail=True disassembly.

Output: cardA.py and cardA.txt under the cardA directory. cardA.txt must contain:

E1 EXE SHA256, image base, section count, insn.tsv row count, ascending assertion, symbols.json class count, and confirmation of expected EXE hash 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.

E2 The containing function of 0x5d8713: measured entry address by nearest preceding ret plus alignment nops, first ret address, instruction count, and raw bytes at entry and first ret. List all instructions in this function with address, bytes, mnemonic, operands.

E3 Every branch path converging on 0x5d8713 inside that function: exact source addresses, branch opcodes, targets, and the condition that leads to the direct allocation call at 0x5d8704.

E4 Exact call-reference census for the measured function entry: count direct call and jmp instructions whose operand matches the entry address in the TSV, and count raw .text occurrences of the 4-byte little-endian entry immediate. State both counts and list any addresses found.

E5 The vtable 0x7eed20 identity from raw PE bytes: eight dwords at 0x7eed20 through 0x7eed3c, the class in symbols.json whose vtable_va is 007EED20, and its seven vfuncs. Confirm that the store at 0x5d8713 writes this vtable to object offset 0.

E6 Exact instruction window around each direct call inside the function: address of call, call target, and the nearest preceding push in a bounded eight-instruction window stopping at ret/call. Classify the push operand as imm8, imm32, register, memory, or none. State the exact push constant before the allocation call at 0x5d8704 and before any other call to the same target. Do not interpret the constant as runtime bytes.

E7 Sibling comparison: find the function containing the store of vtable 0x7eed40 at 0x5d86eb, give its measured entry and first ret by the same rule, and list its direct calls and push constants. Report whether it calls 0x7c8e17 with the same push-constant semantics or differs.

E8 Positive controls: raw bytes at 0x5d8713 equal c70620ed7e00 in both PE and TSV; symbols.json contains 007EED20; the TSV call target 0x7c8e17 exists. Negative controls: zero raw immediate references to the measured function entry if none exist; zero direct calls to 0x7eed20; no store of 0x7eed20 to displacement 0 inside the CCINIClass constructor 0x5d5b60 or lazy initializer 0x5d67b0.

E9 Conclusion: state which claims are statically confirmed and which remain undecidable without runtime. Do not assert heap addresses, source-level class names beyond symbols.json, or that a push constant is a byte count unless directly visible in bytes.

Add a SELF-CHECK section with at least 20 PASS or FAIL lines computed from measured data. All files LF only, zero CR, zero backticks. After writing the two files, run cardA.py once and report its PASS and FAIL counts in the final response.
