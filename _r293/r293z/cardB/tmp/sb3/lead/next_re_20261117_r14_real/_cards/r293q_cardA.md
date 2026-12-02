# R293Q Card A - hy4flash-free - exec - 80 turns

Static-only task on t628. Do not start gamemd.exe. Do not inspect harness, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Do not use backticks anywhere in scripts or evidence. Write only under /home/t628/projects/ra2-campaign-forge/_r293/r293q/cardA. Use ONE Python command to emit all evidence, statistics, positive and negative controls, and self-checks in a single pass. Request 80 turns and deliver as soon as reproducible.

Question: Within the CCINIClass constructor at 0x5d5b60 and lazy initializer at 0x5d67b0, is offset +0x38 a second polymorphic vptr or a container member? What exact field offsets are read and written, by which instructions, and how do the two +0x38 stores differ from the two slot-0 vptr installs?

Discriminating observations: a byte-level field-access census over each function body (from entry to its first ret, using the TSV instruction stream), listing every instruction with a memory operand of the form [reg+disp] or [reg+disp*scale], separating stack-pointer-based accesses from object-pointer-based accesses; the exact addresses and bytes of all stores of 0x7e1af4 and 0x7eed20; classification of the 0x5d5bde/0x5d5c32 and 0x5d681d/0x5d6839 stores as dword pointer stores into +0x38; any reads of +0x38 within each body and their upstream pointer loads; the lazy-initializer guard at 0x5d67b7/0x5d67bd/0x5d67c0.

Inputs: _r281_lead/insn.tsv (tab-separated hex address, hex bytes, mnemonic, operands), out/reverse/symbols.json, ra2bench/gamemd.exe (PE). Compute raw PE bytes independently for every quoted address. Do not rely on prior round conclusions without measuring them.

Output: cardA.py and cardA.txt under the cardA directory. cardA.txt must contain:

E1 EXE SHA256, image base, section count, insn.tsv total row count, ascending-address assertion, and symbols.json class count. State the expected EXE hash 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 and confirm or refute it.

E2 Function boundaries by first-ret rule for entries 0x5d5b60 and 0x5d67b0: first ret address, instruction count, and raw bytes at each entry. Also find the nearest preceding ret before each entry.

E3 All memory-operand instructions inside each function body. For each, output address, bytes, mnemonic, operand text, and the base register plus displacement parsed from the operand. Group by displacement value. Separate esp-based accesses (stack) from non-esp-based accesses (candidate object/heap). Report the top displacements with counts for non-esp bases.

E4 The exact stores of 0x7e1af4 and 0x7eed20 inside both bodies. Report address, bytes, width implied by opcode, destination operand, and source immediate. Confirm the four known sites 0x5d5be1, 0x5d5c23, 0x5d6826, and 0x5d6839 and classify each as slot-0 vptr install or +0x38 store. Negative control: count of writes of 0x7eed20 to displacement 0.

E5 Every read of displacement 0x38 inside both bodies with exact instruction address, bytes, base register, and the closest preceding instruction that loads that base register. State whether any read feeds an indirect call or an offset-scaled lookup.

E6 Lazy guard chain: raw bytes and disassembly for 0x5d67b7 xor ebx,ebx, 0x5d67bd cmp [edi+0x38],ebx, 0x5d67c0 jne 0x5d6885. Confirm the branch target and whether the guarded body contains a +0x38 store.

E7 Positive controls: symbols.json has CCINIClass vtable 007E1AF4 and vfunc_count 1; the byte sequence c70620ed7e00 exists at 0x5d6839 in both PE and TSV. Negative controls: no direct call instruction in the TSV whose operand is 0x7eed20; no instruction store of 0x7eed20 to displacement 0x00 inside these two bodies.

E8 Conclusion: state which claims are statically confirmed, which remain undecidable without runtime, and do not assert source-level class names, heap addresses, or runtime object types for the +0x38 field.

Add a SELF-CHECK section with at least 20 PASS or FAIL lines computed from measured data. All files LF only, zero CR, zero backticks. After writing the two files, run cardA.py once and report its PASS and FAIL counts in the final response.
