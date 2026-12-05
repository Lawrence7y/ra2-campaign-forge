# R367 Card A - residual COL structure classification

Role: executor. Requested budget: 80 turns. Work only on t628 static evidence. Do not launch gamemd.exe and do not perform any dynamic inference.

Question to answer: R366 showed 88 class records whose vt-4 dword X is COL-shaped but is not any recorded col_va. Is each X an embedded base-class COL slot belonging to another recorded class, or a separately allocated descriptor? Decide from bytes and symbols.json bases fields only.

Observations that distinguish hypotheses: H1 embedded requires that X lies inside a recorded class COL neighborhood or is referenced as a base pointer from a recorded class hierarchy structure, with symbols.json bases linking an owner class. H2 separate requires that X has no such embedding or base xref and its own 48-byte window is self-contained. H3 inconclusive requires that windows and xrefs cannot be located byte-exactly. Use exact integer equality and PE VA mapping, never symbol-name guessing.

Inputs:
1. Write one self-contained script verify_residual_structure.py under _r367/cardA. Load out/reverse/symbols.json and ra2bench/gamemd.exe with pefile; compute sha256 for both; record image base, section table and capstone version. Map VA to file offset with virtual-size and raw-size bounds and reject one byte past section end. Never use md.detail=True on a whole section; if any disassembly is needed use disasm_lite in chunks no larger than 64 KB and only open detail on individual addresses.
2. Recompute from disk the 988 raw class records, 954 mapped-valid, 866 H2 pass, 954 chain pass and 88 residual records exactly as R366 did. Do not copy counts from prior rounds or reports. For each residual, record class name, vt, recorded col, td, X and the dword at X+12.
3. For every X, dump a 48-byte window at X-16 and a 48-byte window at X, print bytes as hex and as little-endian dwords, and test which dwords in each window equal any recorded col_va, td, or vt of any class. Mark whether X itself lies within any 64-byte neighborhood of a recorded col_va whether or not that neighborhood owner passes H2.
4. Search the entire raw file for little-endian dword occurrences of each distinct X value, reporting up to eight hits per value with section, VA, file offset and capped total up to 2000. Classify each hit as code operand in .text, a dword slot inside a recorded COL neighborhood, or ambiguous data. Explicitly count X hits that are inside any recorded class COL neighborhood.
5. Use symbols.json bases fields: for every class name in a residual record, print bases, and for every X value test whether any base name maps to a class whose col_va equals X or whose COL neighborhood contains X. Also test whether X equals any recorded class vtable_va minus 4. Print per-record evidence flags for embedded-base versus separate-descriptor.
6. Apply exact classification rules: embedded if X falls in a recorded COL neighborhood and either a base name resolves to that owner or a raw dword xref to X lies inside that neighborhood; separate if X has no such neighborhood and at most one raw dword xref; inconclusive otherwise. Report the full per-record table and a verdict H1 or H2 or H3 by majority with all counts.
7. Self tests: PE mapping acceptance for every dumped window and rejection one byte past section end; byte-to-dword roundtrip on every window; positive control taking a known H2 record vt-4 and verifying it equals that record col and falls in its own neighborhood; fake dword equal to residual X XOR 0xA5A5A5A5 that must match zero recorded COL values and zero raw dword hits cap; and assertion that H2 pass plus residual plus failing-chain equals mapped-valid records.

Deliverables under _r367/cardA:
- verify_residual_structure.py with all logic, positive controls and negative controls.
- evidence.txt containing both input hashes, recomputed selection counts, all 88 per-record windows and flags, xref tables, bases-field checks, classification counts, self tests and capstone version.
- residual_structure.json machine-readable with verdict, reason, all counts and all per-record fields.
- report.md with VERDICT, reason, exact observed numbers, artifact paths and actual turns used.

Discipline:
- One script command must produce the complete evidence bundle. Do not spend turns on single-point probes.
- All numbers must be computed from disk. No estimates.
- Never run md.detail=True on the whole 4 MB text section.
- Do not edit any CR file, gate file, FACT_INDEX or any path outside _r367/cardA.
- Final response must be a short summary with the verdict, key numbers, artifact paths and actual turns used.
