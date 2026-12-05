# R362 Card B · clear-slot consumer path

Role: executor. Requested budget: 80 turns. Work only on t628 static evidence. Do not launch gamemd.exe and do not perform any dynamic inference.

Question to answer: in the R361 consumer path around 0x77c960 and the related addresses 0x7c970c and 0x7c8b3d, does the callee 0x7b46f0 clear a pointer slot inside an object array, or a standalone dword handle?

Observation that distinguishes the hypotheses: H1 array-slot is supported when the argument passed to 0x7b46f0 is provably address of an element of the global array based at 0x00b76988 with index from count at 0x00b76980, and the callee writes zero to that dword. H2 standalone-handle is supported when the argument comes from a local, register-only scalar, or a distinct global that is not derived from that array. H3 applies when static bytes cannot discriminate.

Inputs:
1. Read all R361 Card B evidence under _r361/cardB and the matched code in ra2bench/gamemd.exe. Recompute all claims from bytes; do not copy R361 numbers.
2. Map code VAs 0x77c960, 0x7b46f0, 0x7c970c, 0x7c8b3d and 0x7c978a to PE sections and file offsets. Print 64-byte raw byte windows for each address and decode them with capstone in small slices. Include instruction address, bytes, mnemonic and operands from the first diverging branch through the call and return path where practical.
3. Recompute exact operand xref counts in .text for the globals 0x00b76980 and 0x00b76988, for the call targets 0x7b46f0 and 0x77c960, and for two fake controls: 0x00b76980 XOR 0x5A5A5A5A and 0x7b46f0 XOR 0x3C3C3C3C. For every hit up to 20, print address, bytes, mnemonic and operand text. A fake control must be zero. A known real target must be nonzero as positive control; if none is available, state that explicitly.
4. Recompute the data flow into the call at 0x77c960. Search backward in the same function using static instruction slices for the signed count load from 0x00b76980, the base load from 0x00b76988, the lea ecx,[eax+esi*4] style index calculation, and any call to 0x7b46f0. Print the exact instruction slice with addresses and bytes. State whether the pointer arithmetic scales by 4 and whether the callee argument is ecx or another register.
5. Disassemble 0x7b46f0 through its return. Show the exact instruction that reads dword ptr from the argument register and the exact instruction that clears dword ptr at the same address. Include a control slice from 0x7c970c and 0x7c8b3d showing whether they feed the same address expression or touch unrelated globals.
6. Include self tests: PE mapping acceptance for each selected VA and rejection one byte past the section end; byte-to-disassembly roundtrip for at least two slices; fake-control zero xref; positive-control nonzero xref; and a data-flow assertion that the array index scale is 4 if and only if the lea operand is observed.

Deliverables under _r362/cardB:
- verify_handle.py with all logic and both positive and negative controls.
- evidence.txt containing raw windows, instruction slices, xref counts, sample hits, self tests, sha256 of gamemd.exe and sha256 of symbols.json if used.
- handle_slice.json with machine-readable results.
- report.md with VERDICT H1, H2 or H3, the reason, exact observed numbers and actual turn count used.

Discipline:
- One script command must produce the full evidence bundle. Do not spend turns on single-point probes.
- All numbers must be computed from disk. No estimates.
- Never use md.detail=True for a whole 4 MB .text scan. Use disasm_lite or 64 KB chunks and release objects.
- Do not edit any CR file, gate file, FACT_INDEX or any path outside _r362/cardB.
- Final response must be a short summary with the verdict, key numbers, artifact paths and actual turns used.
