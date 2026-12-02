# R293 Card A - hy4flash-free - exec - 80 turns

Static-only task on t628. Do not start gamemd.exe. Do not inspect harness, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Do not use backticks anywhere in scripts or evidence. Write only under /home/t628/projects/ra2-campaign-forge/_r293/r293p/cardA. Use one Python command to emit all evidence, statistics, positive and negative controls, and self-checks in a single pass. Request 80 turns and deliver as soon as reproducible.

Question: Across all call sites to 0x7c8e17, what are the static argument shapes pushed by the caller, beyond the 11 known push 0x58 pairs? Can a single discriminating rule classify every site by nearest preceding push operand form and expose any site with no statically visible push?

Discriminating observations: all exact E8 rel32 references to 0x7c8e17 in both insn.tsv and raw PE bytes; for each call site, list push instructions in the 8 immediately preceding instructions, classifying the nearest push by operand type (imm8, imm32, register, memory, other) and recording whether a push 1 appears from the caller; count and give representative addresses for each class; check whether the known 11 push 0x58 pairs are recovered by the same rule; check consistency between TSV call count and raw E8 count.

Inputs: _r281_lead/insn.tsv, out/reverse/symbols.json, ra2bench/gamemd.exe. Output: cardA.py and cardA.txt.

Deliver all of the following in cardA.txt:

E1 PE SHA256, image base, section count, insn.tsv row count, ascending-address assertion. State that the EXE hash must equal 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.

E2 Exact call reference count to 0x7c8e17 from insn.tsv using normalized call operand, and independently from scanning raw PE bytes for E8 rel32 resolving to 0x7c8e17. State both counts and whether they match. Give the first 20 and last 20 call addresses.

E3 For every call site, scan up to 8 preceding instructions in address order, stopping early at ret, call, or function-boundary markers if present. Record all push instructions found with address and operand. Classify the nearest push into imm8, imm32, register, memory, or other; also record the exact immediate value for imm pushes. Output counts per class and up to 20 example addresses per class.

E4 Special class counts with example addresses: push 0x58 then call within 8 instructions; push 1 then call within 8 instructions; push register then call; push memory then call; no push within 8 instructions. State whether every call site falls into exactly one primary class.

E5 Verify the 11 known push 0x58 addresses 0x48be97, 0x52cbfb, 0x52ccdb, 0x52cdf1, 0x52cf46, 0x59820a, 0x5d67c7, 0x6c103c, 0x6c14bc, 0x6f4134, 0x7274e2 are recovered, and state whether 0x5d5bd9 is absent under this window rule. Give the reason from measured instruction distance.

E6 Positive controls: raw bytes at 0x7c8e17 from both PE and TSV are 6a01ff742408e8200600005959c3; CCINIClass vtable 0x7e1af4 exists in symbols.json; raw push 0x58 imm8 opcode 6a58 occurs at 0x5d67c7. Negative controls: exact call operand 0x7c8e18 count zero; push 0x59 within 8 before any 0x7c8e17 call count zero.

E7 Conclusion: state which argument-shape claims are statically confirmed, which remain undecidable without runtime, and do not infer an object type, allocation size meaning, or source-level class name from a pushed immediate.

Add a SELF-CHECK section with at least 20 PASS or FAIL lines computed from the measured data. All files LF only, zero CR, zero backticks.

After writing cardA.py and cardA.txt, run cardA.py once and report its PASS and FAIL counts in the final response.