# R365 Card A · population-wide MSVC RTTI layout audit

Role: executor. Requested budget: 80 turns. Work only on t628 static evidence. Do not launch gamemd.exe and do not perform any dynamic inference.

Question to answer: in out/reverse/symbols.json mapped against ra2bench/gamemd.exe, do class records realize an MSVC-style runtime type graph, and what is the exact byte-level relation among vtable_va, col_va and type_descriptor_va? Specifically test these hypotheses: H1 conventional vt-8 equals COL and vt-4 equals type descriptor; H2 indirect MSVC layout where vt-4 equals COL, col+12 equals type descriptor, type descriptor +0 equals the shared type_info vftable, and vt-8 is a separate per-class code pointer that often equals col-4; H3 evidence incomplete.

Observation that distinguishes hypotheses: each relation must be tested by exact integer comparison against the little-endian dwords read from the PE-mapped file offsets, never from symbol names alone. H1 requires both vt-8==col and vt-4==td; H2 requires the chain vt-4==col, col+12==td, td+0==shared type_info_vftable from symbols.json diagnostics, and reports how often vt-8 equals col-4 versus other code addresses. H3 applies if PE mapping, byte reads or exact comparisons cannot be reproduced.

Inputs:
1. Write one self-contained script verify_rtti_layout.py that loads symbols.json and gamemd.exe with pefile, computes sha256 of both inputs, maps VA to file offset with section virtual size and raw size bounds, and rejects VAs one byte past section end. Record the image base, section table and capstone version. Never use md.detail=True on the whole text section; if any disassembly is needed, use disasm_lite chunks no larger than 64 KB and only open detail on individual addresses.
2. Recompute the class selection from disk: total class records; records with all three of vtable_va, col_va and type_descriptor_va parseable as hex integers; records whose vt, col and td all map inside readable PE sections; and invalid/unmapped counts. Do not copy counts from prior rounds.
3. For every valid record compute exact equality counts and percentages for these relations: vt-4 equals col; vt-8 equals col; col+12 equals td; td+0 equals diagnostics.type_info_vftable_va; td+8 equals the four-byte signature 2e 3f 41 56 read as a little-endian dword; vt-8 equals col-4; vt-8 equals col+16; vt-8 equals td+16; vt-8 lies in .text; and vt-8 equals zero. Count each relation independently and report the overlap of vt-4==col AND col+12==td AND td+0==vftable.
4. Dump full 48-byte byte windows and dword tables at vt-16, col-16 and td-8 for five named classes: DynamicVectorClass at H, DynamicVectorClass at I, CComObject for VCDownloadEventSink ATL, BlitPlain at E, and VectorClass at H. Use exact class names from symbols.json. For each, print vt-8, vt-4, col, col-4, col+12, td, td+0 and td+8 as hex and mark each relation pass or fail.
5. For the same five classes, search the entire raw binary for little-endian dword occurrences of vt-8, col, col-4, td and type_info_vftable_va. For each target report up to the first twelve hits as section plus VA plus file offset, and count occurrences up to a cap of 2000. Explain in the report which hits are structural and which are code references without claiming run-time identity.
6. Self tests: PE mapping acceptance for every dumped address and rejection one byte past section end; byte-to-dword roundtrip using struct.unpack on each dumped window; a synthetic positive control using a real class COL dword at vt-4; a fake key equal to vt XOR 0xA5A5A5A5 that must not be treated as a class metadata address; and a check that relation percentages are computed from the valid-record denominator. If capstone is imported, assert its version and tuple arity using disasm_lite on one 64-byte slice.

Deliverables under _r365/cardA:
- verify_rtti_layout.py with all logic, positive controls and negative controls.
- evidence.txt containing input hashes, selection counts, all population equality counts and percentages, five full byte windows and dword tables, raw dword hit tables, self tests and capstone version.
- rtti_layout.json machine-readable with verdict H1, H2 or H3, reason, every count, every percentage and all five per-class records.
- report.md with VERDICT, reason, exact observed numbers, artifact paths and actual turn count used.

Discipline:
- One script command must produce the full evidence bundle. Do not spend turns on single-point probes.
- All numbers must be computed from disk. No estimates.
- Never run md.detail=True on the whole .text section. Use disasm_lite or 64 KB chunks and release objects.
- Do not edit any CR file, gate file, FACT_INDEX or any path outside _r365/cardA.
- Final response must be a short summary with the verdict, key numbers, artifact paths and actual turns used.
