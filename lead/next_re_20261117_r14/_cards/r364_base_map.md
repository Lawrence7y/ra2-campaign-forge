# R364 Card B · map scale-4 global bases for slot-clear primitive

Role: executor. Requested budget: 80 turns. Work only on t628 static evidence. Do not launch gamemd.exe and do not perform any dynamic inference.

Question to answer: for the 15 distinct global dword bases feeding scale-4 index LEA call sites to the slot-clear primitive at 0x7b46f0 measured in R363, can static evidence map each base to an owning module, object class or named array in out/reverse/symbols.json and other local symbol tables, and do at least three new bases besides 0x00b76988 have byte-consistent instruction slices showing count load, base load, scale-4 LEA and call?

Observation that distinguishes the hypotheses: H1 resolved-base is supported when at least three bases besides 0x00b76988 map to a named symbol or class with exact address equality and the call site slice is byte-consistent and decodes cleanly. H2 weak is supported when fewer than three bases resolve by exact equality even though instruction slices decode. H3 applies when the site decoding itself cannot be reproduced.

Inputs:
1. Read R363 Card B files under _r363/cardB, especially xref_classes.json and evidence.txt, and the matched binary ra2bench/gamemd.exe. Recompute the set of 15 scale-4 bases from bytes with an independent implementation; do not copy R363 numbers as facts. Note that capstone 5.0.7 disasm_lite yields four-tuples (addr, id, mnemonic, op_str) and unpack accordingly; getting this wrong produced a known false verdict in R363 and must not recur.
2. Reproduce the 791 exact-operand call/jmp site scan with capstone disasm_lite in chunks no larger than 64 KB; never use md.detail=True on the whole section. For each site identified as scale-4 index LEA with a global dword base in R363, record site address, exact base VA and the supporting instruction rows. Deduplicate bases and report the count.
3. Load out/reverse/symbols.json and enumerate every symbol category that carries a VA or address. For each of the 15 bases, test exact integer equality against every symbol address, and also test containment in symbol-declared ranges if such ranges exist. Report the matched symbol name and category or explicitly unresolved. Include a fake base equal to 0x00b76988 XOR 0x5A5A5A5A as a negative control that must resolve zero times.
4. Select at least three bases besides 0x00b76988 that resolve to a named symbol or class, or if fewer resolve select the first three unresolved bases by ascending VA. For each, open a targeted detail disassembly window of at most 160 bytes before the call and 32 bytes after, using md.detail=True only on that small local slice. Print exact bytes and decoded rows for count load, base load, scale-4 LEA and the call to 0x7b46f0. Verify each printed byte slice against the raw file bytes at the mapped offset.
5. Include self tests: PE mapping acceptance for each printed slice and rejection one byte past the section end; a positive control that 0x00b76988 is among the R363 bases; a fake-base negative control resolving zero symbols; a byte-to-detail roundtrip on each selected slice; and an assertion that the per-classification site counts sum to the decoded site total.

Deliverables under _r364/cardB:
- verify_base_map.py with all logic and both positive and negative controls.
- evidence.txt containing the reproduced base list with counts, the full symbol resolution table for all 15 bases, the selected slices with byte-consistency checks, self tests, sha256 of gamemd.exe and sha256 of symbols.json.
- base_map.json with machine-readable results, including every base, every resolution candidate and every selected slice.
- report.md with VERDICT H1, H2 or H3, the reason, exact observed numbers and the actual turn count used.

Discipline:
- One script command must produce the full evidence bundle. Do not spend turns on single-point probes.
- All numbers must be computed from disk. No estimates.
- Never use md.detail=True for a whole 4 MB .text scan. Use disasm_lite or 64 KB chunks and release objects.
- Do not edit any CR file, gate file, FACT_INDEX or any path outside _r364/cardB.
- Final response must be a short summary with the verdict, key numbers, artifact paths and actual turns used.
