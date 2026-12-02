# R293Q Card B - hy4flash-free - exec - 80 turns

Static-only task on t628. Do not start gamemd.exe. Do not inspect harness, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Do not use backticks anywhere in scripts or evidence. Write only under /home/t628/projects/ra2-campaign-forge/_r293/r293q/cardB. Use ONE Python command to emit all evidence, statistics, positive and negative controls, and self-checks in a single pass. Request 80 turns and deliver as soon as reproducible.

Question: What is the identity of the vtable 0x7eed20 installed at CCINIClass+0x38, and does its slot function set match any RTTI class in symbols.json? Independently test whether +0x38 is a polymorphic vptr or a member container whose first dword happens to hold a vtable address.

Discriminating observations: the eight dwords at 0x7eed20 and at 0x7eed1c read from raw PE bytes; the full symbols.json class table search for vtable_va equal to 0x7eed20, 0x7eed1c, 0x7eed24, and the nearest below/above vtable addresses; the COL and type_descriptor addresses at 0x7eed18/0x7eed14 and their decoded RTTI name strings; the function bodies at 0x5d8110, 0x5d8140, 0x5d8160, and 0x5d87e0 by first-ret rule, with instruction counts, call targets, direct call-reference counts, and field offsets touched; comparison with the seven-slot dynamic vector vtable 0x7eb82c and its slot functions 0x538ae0/0x538520/0x5386a0/0x5384c0/0x538750/0x5384f0/0x538510; every read of +0x38 outside the constructor and lazy initializer within a small corpus of TSV instruction addresses carrying [reg+0x38] operands.

Inputs: _r281_lead/insn.tsv, out/reverse/symbols.json, ra2bench/gamemd.exe. Do not rely on prior round conclusions without measuring them. Use md.disasm_lite for any wide scan; open capstone detail only on individual hit addresses, never across the whole .text segment.

Output: cardB.py and cardB.txt under the cardB directory. cardB.txt must contain:

E1 EXE SHA256, image base, section count, insn.tsv row count, ascending assertion, and symbols.json class count. Confirm the expected EXE hash 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.

E2 Raw PE bytes at 0x7eed14, 0x7eed18, 0x7eed1c, and 0x7eed20. Decode the four dwords as VA values. Report the RTTI name string at type_descriptor_va + 0xc if it is readable, and the COL name if readable. State whether symbols.json contains an entry with vtable_va exactly 0x7eed20; if not, list the nearest two vtable_va values below and above with class names.

E3 The eight slot dwords at 0x7eed20..0x7eed3c as VA values, matched against the vfuncs list of every class whose vtable_va is within 0x7ed000..0x7ef000. Report for each slot whether it appears in any class vfuncs list and which class, or none.

E4 Function bodies by first-ret rule for 0x5d8110, 0x5d8140, 0x5d8160, 0x5d87e0: first ret address, instruction count, and exact call targets from the TSV. Report exact call-reference counts for each target from the full TSV and off-by-one negative controls. Report which object offsets are accessed in each body.

E5 Compare slot sets: list the seven vfuncs of 0x7eb82c (DynamicVectorClass<CCINIClass *>) and 0x7eb80c (VectorClass<CCINIClass *>) and state the exact count of slots shared with 0x7eed20. Does the 0x7eed20 slot set match either class fully or partially? Give the intersection lists.

E6 Field-access census: count all TSV instructions with operand text containing the literal [reg+0x38] pattern for common registers eax/ebx/ecx/edx/esi/edi/ebp (not esp), group by mnemonic and by address range; list the first 30 and last 30 addresses. State how many of these fall inside the 0x5d5b60 and 0x5d67b0 bodies versus outside, and whether the outside sites include indirect calls through the loaded value.

E7 Positive controls: CCINIClass vtable 007E1AF4 exists with vfunc_count 1; 0x7eb82c and 0x7eb80c exist in symbols.json; raw bytes at 0x7c8e17 from PE and TSV both equal 6a01ff742408e8200600005959c3. Negative controls: symbols.json has zero classes with vtable_va exactly 0x7eed20; TSV has zero direct call instructions whose operand is 0x5d8110.

E8 Conclusion: state which claims are statically confirmed, which remain undecidable without runtime, and do not assert that the +0x38 field is a vector, a vptr, or a specific YRpp type without byte-level support. Distinguish the RTTI-visible class (if any) from the installed pointer.

Add a SELF-CHECK section with at least 20 PASS or FAIL lines computed from measured data. All files LF only, zero CR, zero backticks. After writing the two files, run cardB.py once and report its PASS and FAIL counts in the final response.
