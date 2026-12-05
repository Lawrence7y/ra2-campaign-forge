# R363 Card B · classify xrefs to slot-clear primitive

Role: executor. Requested budget: 80 turns. Work only on t628 static evidence. Do not launch gamemd.exe and do not perform any dynamic inference.

Question to answer: of the 791 exact operand references to 0x7b46f0 measured in R362, how many pass an argument derived from the global array base 0x00b76988 with scale-4 indexing, and how many use other address expressions? Is 0x7b46f0 a generic slot-clear primitive reused across multiple object arrays?

Observation that distinguishes the hypotheses: H1 generic primitive is supported when exact-operand call sites to 0x7b46f0 span multiple distinct global-array base globals with scale-4 index expressions and the callee always clears dword ptr [argument]. H2 specialized is supported when all call sites resolve to the single 0x00b76988 array or to standalone scalars. H3 applies when static decoding cannot classify a majority of sites.

Inputs:
1. Read R362 Card B files under _r362/cardB and the matched binary ra2bench/gamemd.exe. Recompute the 791 count with an independent implementation; do not copy R362 numbers as facts.
2. Scan .text linearly with capstone disasm_lite in chunks no larger than 64 KB; never use md.detail=True for the whole section. Find every instruction whose encoded displacement or immediate operand is exactly 0x7b46f0. Record address, bytes, mnemonic and operand text for up to the first 40 hits and the exact total count.
3. For each unique hit address that is a call or jmp, open a targeted detail disassembly window of at most 128 bytes before the hit and 32 bytes after, using md.detail=True only on that small local slice. Classify the call argument expression by looking for: scale-4 index lea with a global dword base, any other scale factor, a plain global dword address, a register-only local scalar, a stack address, or undecodable. Record the classification and the exact instruction rows supporting it.
4. Extract all global dword addresses referenced inside each call window and count the frequency of each base global across classified sites. Determine how many distinct global bases feed scale-4 arrays. Specifically check 0x00b76980 and 0x00b76988 counts in these windows.
5. Re-disassemble 0x7b46f0 through its return and confirm the read and clear instructions. Include exact bytes and operands.
6. Include self tests: recompute exact 0x7b46f0 xref total and a fake control 0x7b46f0 XOR 0x3C3C3C3C equal to zero; positive control 0x00b76988 nonzero; PE mapping acceptance and one-past-section-end rejection; a byte-to-detail roundtrip on the 0x77c974 call slice; and an assertion that total classified counts sum to the number of decoded call sites.

Deliverables under _r363/cardB:
- verify_xref_classes.py with all logic and both positive and negative controls.
- evidence.txt containing total xref count, 40 sample hits, classification table with supporting instruction rows, base-global frequency table, callee slice, self tests, sha256 of gamemd.exe and sha256 of symbols.json if used.
- xref_classes.json with machine-readable results, including every classified site and the sanity totals.
- report.md with VERDICT H1, H2 or H3, the reason, exact observed numbers and actual turn count used.

Discipline:
- One script command must produce the full evidence bundle. Do not spend turns on single-point probes.
- All numbers must be computed from disk. No estimates.
- Never use md.detail=True for a whole 4 MB .text scan. Use disasm_lite or 64 KB chunks and release objects.
- Do not edit any CR file, gate file, FACT_INDEX or any path outside _r363/cardB.
- Final response must be a short summary with the verdict, key numbers, artifact paths and actual turns used.
