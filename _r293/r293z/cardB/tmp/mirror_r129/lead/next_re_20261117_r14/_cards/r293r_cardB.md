# R293R Card B - hy4flash-free - exec - 80 turns

Static-only task on t628. Do not start gamemd.exe. Do not inspect harness, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Do not use backticks anywhere in scripts or evidence. Write only under /home/t628/projects/ra2-campaign-forge/_r293/r293r/cardB. Use ONE Python command to emit all evidence, statistics, positive and negative controls, and self-checks in a single pass. Request 80 turns and deliver as soon as reproducible.

Question: At the destructor call sequence 0x5d5d59 through 0x5d5d64, does the value at CCINIClass+0x38 behave as a pointer to an object whose first dword is a vptr, and can that vptr be classified by the statically visible RTTI and vfunc tables?

Discriminating observations: the exact instruction bytes and register dataflow from the +0x38 load to the indirect call; whether the call consumes the first dword of the pointee as a vptr and slot 0 as the virtual function; the same pattern in the vector-element destruction loop at 0x5d5d36 through 0x5d5d44; a list of all classes in symbols.json whose vfunc slot 0 could be the target without runtime data; the identities of vtable 0x7eed20 and 0x7eed40 and their slot-0 functions; the raw byte chains at vtable minus 4 for both; and a census of all similar patterns in the TSV where a register is loaded from a memory operand with displacement 0x38 and then the first dword is loaded and used in an indirect call.

Inputs: _r281_lead/insn.tsv, out/reverse/symbols.json, ra2bench/gamemd.exe. Compute raw PE bytes independently for every quoted address. Do not rely on prior round conclusions without measuring them. Use md.disasm_lite for any wide scan; open capstone detail only on individual hit addresses, never across the whole .text segment. Never materialize a 4MB md.detail=True disassembly.

Output: cardB.py and cardB.txt under the cardB directory. cardB.txt must contain:

E1 EXE SHA256, image base, section count, insn.tsv row count, ascending assertion, symbols.json class count, and confirmation of expected EXE hash 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.

E2 Exact destructor instructions at 0x5d5d20 through 0x5d5d70 from TSV and raw PE: full address, bytes, mnemonic, operand listing. Identify the measured first ret of the function from 0x5d5d20.

E3 Register dataflow at 0x5d5d59 through 0x5d5d64: state the exact bytes 8b4e38, 3bcb, 7406, 8b11, 6a01, ff12; give the branch target of 0x5d5d5e; describe the two dereferences and the call operand. Confirm whether ecx carries the +0x38 value, edx carries the pointee first dword, and the call target is dword ptr [edx] with one pushed argument.

E4 The element-destruction loop at 0x5d5d36 through 0x5d5d44: list exact instructions and bytes, and state whether it uses the identical vptr-first-dword indirect call pattern on vector elements. Give the loop bound source at 0x5d5d2f and the termination condition.

E5 Static RTTI classification candidates: enumerate every class in symbols.json whose vfuncs list has a first slot, and report the first-slot function addresses for vtable 0x7eed20 and 0x7eed40. Decode the RTTI chain at 0x7eed1c and 0x7eed3c including COL, type descriptor, and name strings. State whether the destructor bytes alone can select between these two vptrs, and what extra runtime evidence would be required.

E6 Field-pattern census over the whole TSV: count instructions with a memory operand containing [reg+0x38] for common registers eax, ebx, ecx, edx, esi, edi, ebp; group by mnemonic; list the first 30 and last 30 addresses; then isolate those that are immediately followed within three instructions by a load of dword ptr from that register and an indirect call through the loaded value. Report exact matches with addresses.

E7 Positive controls: raw bytes at 0x5d5d59, 0x5d5d60, and 0x5d5d64 match TSV and equal 8b4e38, 8b11, and ff12; symbols.json contains vtable 007EED20 and 007EED40 with seven vfuncs each. Negative controls: no direct call operand equal to 0x7eed20 or 0x7eed40 in the TSV; the branch at 0x5d5d5e skips the indirect call when ecx is zero.

E8 Conclusion: state which claims are statically confirmed and which remain undecidable without runtime. Do not assert heap addresses, runtime dynamic types, or source-level member names beyond what symbols.json provides.

Add a SELF-CHECK section with at least 20 PASS or FAIL lines computed from measured data. All files LF only, zero CR, zero backticks. After writing the two files, run cardB.py once and report its PASS and FAIL counts in the final response.
