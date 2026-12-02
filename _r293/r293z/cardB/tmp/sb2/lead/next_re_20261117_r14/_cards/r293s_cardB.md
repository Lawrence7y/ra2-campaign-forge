# R293S Card B - hy4flash-free - exec - 80 turns

Static-only task on t628. Never start gamemd.exe. Never inspect harness, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Write no backticks in any script or evidence file. Write only under /home/t628/projects/ra2-campaign-forge/_r293/r293s/cardB. Use ONE Python command that emits all evidence, statistics, positive and negative controls, and self-checks in one single pass. Request 80 turns and deliver as soon as the result is reproducible.

Question: Using an evidence path independent of Card A, determine for the three strict +0x38 vptr-form sites at 0x490556, 0x5d7f56 and 0x5f1966 what object types and call targets are associated, by (a) identifying the containing function entry from raw PE alignment-nop/ret structure using capstone disasm_lite only, (b) finding the callers of each containing function by exact direct-call E8 relative-byte scan in raw .text plus TSV operand census, and (c) listing every vtable-immediate store anywhere in each containing function cross-checked against symbols.json class names.

Discriminating observations: if two of the three sites are in functions that both install the same vtable immediate and share the same caller family, they likely operate on the same class; if their vtable immediates differ, they are distinct classes. A function with no vtable immediate but receiving its object pointer from a call argument cannot be resolved statically.

Inputs: _r281_lead/insn.tsv, out/reverse/symbols.json, ra2bench/gamemd.exe. Verify EXE sha256 equals 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. Compute raw PE bytes independently. Use md.disasm_lite for any wide scan; capstone detail only on individual addresses; never materialize a 4MB md.detail=True disassembly. Stream any wide scan in chunks no larger than 64KB.

Output: cardB.py and cardB.txt under the cardB directory. cardB.txt must contain:

E1 EXE SHA256, image base, section count, insn.tsv row count, ascending assertion, symbols.json class count, expected-hash confirmation.

E2 For each of 0x490556, 0x5d7f56, 0x5f1966 and the reference site 0x5d5d59: containing function entry measured by nearest preceding ret followed solely by alignment nops, first ret after the site, instruction count; raw bytes at entry and first ret. Use capstone disasm_lite in a bounded 4KB window around each site, not the whole .text with detail.

E3 Call-reference census for each measured function entry: count TSV call operands matching the entry address, count raw .text E8 relative references to the entry, and list all source addresses found. If a site's containing function has no static caller, state zero explicitly.

E4 For each containing function: enumerate all immediate constants in the function instruction bytes that equal any vtable_va in symbols.json; for each match give the exact instruction address, raw bytes, and the class name from symbols.json. Also enumerate all stores to displacement 0 of any register with address and bytes.

E5 Positive controls: raw bytes at 0x5d5d59 are 8b4e38; the four strict sites are distinct addresses; symbols.json contains 007EED20; raw E8 scan finds the known caller 0x5d7d08 for function entry 0x5d86d0 as a validation of the scan method. Negative controls: zero matches when scanning for a deliberately wrong entry such as 0x100000; zero vtable-immediate stores in a known non-constructor function window such as 0x5d8713 to 0x5d872a.

E6 Conclusion: for each of the three sites, state the measured containing function, caller count, vtable-immediate evidence, and whether a class identity is statically supportable. Explicitly list what remains undecidable without runtime.

Add a SELF-CHECK section with at least 20 PASS or FAIL lines computed from measured data. All files LF only, zero CR, zero backticks. After writing the two files, run cardB.py once and report its PASS and FAIL counts in the final response.
