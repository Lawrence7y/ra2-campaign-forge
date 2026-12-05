# R362 Card A · non-Blitter vtable layout test

Role: executor. Requested budget: 80 turns. Work only on t628 static evidence. Do not launch gamemd.exe and do not perform any dynamic inference.

Question to answer: among classes in out/reverse/symbols.json that are not Blitter or Blit-derived, does any class realize the conventional MSVC layout where the qword at vtable VA minus 8 equals the class COL or complete object locator VA and the qword at vtable VA minus 4 equals the RTTI type descriptor VA?

Observation that distinguishes the hypotheses: H1 requires exact equality of both metadata qwords in the 40-byte PE window at the candidate vtable, vfunc qwords matching recorded vtable slots, and exact operand xrefs showing the metadata addresses are referenced from real code. H0 is supported when the chosen non-Blitter candidate has neither equality and no coherent xref pattern. H2 applies when evidence is incomplete or ambiguous.

Inputs:
1. Read out/reverse/symbols.json and any R361 Card A files under _r361/cardA. Recompute all claims from bytes; do not copy R361 numbers.
2. Use this reproducible selection rule. Parse class records with class name, col_va, type_descriptor_va and vtable_va fields, or the obvious equivalent keys if names differ. Exclude any class whose name contains Blit or Blitter case-insensitively. Keep only records where all three VAs are valid integers and vtable_va maps inside a readable PE section. Choose the lexicographically smallest class name. If no record qualifies, choose the record with the smallest vtable_va and record why the preferred rule failed. List the qualifying count and the first ten candidate names so the selection is auditable.
3. Open ra2bench/gamemd.exe with pefile. Map the chosen vtable VA to a file offset. Dump the 40-byte window from vtable_va minus 16 through vtable_va plus 24. Print each byte in hex and decode qwords at vt-16, vt-8, vt-4, vt+0, vt+4, vt+8, vt+12, vt+16 and vt+20.
4. Build an equality table for vt-8 versus col_va and vt-4 versus type_descriptor_va. Also print the qword values at vt+0 and later slots against any recorded vfunc list. Mark each comparison pass or fail using exact integer equality.
5. For exact operand xrefs, scan .text linearly with capstone disasm_lite in chunks no larger than 64 KB, never with md.detail=True on the whole section. Check encoded displacement and immediate operands by byte pattern and by targeted detail disassembly only on candidate hit addresses. Count exact operand references to vt-8, vt-4, col_va, type_descriptor_va, vtable_va, the first five vfunc addresses, and one fake key equal to the chosen vtable_va XOR 0xA5A5A5A5. Record instruction address, bytes, mnemonic and operand text for every hit up to the first 20 per target. Include a positive control target with known nonzero xrefs, such as vtable_va or vt+24 when available, and a negative control with expected zero xrefs. State if a positive control is absent.
6. Include a PE mapping self test that the chosen vtable VA maps to the expected section and that a VA one byte past the section end is rejected. Include a byte roundtrip self test that reading the dumped file offsets equals the qword decode buffer. Include a disassembly self test that disasm_lite scanning finds the known R361 comparison target vt+24 count if that target is selected, or prints not applicable with a reason.

Deliverables under _r362/cardA:
- verify_layout.py with all logic and both positive and negative controls.
- evidence.txt containing the selection rule output, PE window, qword table, equality table, xref counts, sample hit instructions, self tests, sha256 of gamemd.exe and sha256 of symbols.json.
- vtable_layout.json with machine-readable results.
- report.md with VERDICT H1, H2 or H0, the reason, the exact observed numbers and the actual turn count used.

Discipline:
- One script command must produce the full evidence bundle. Do not spend turns on single-point probes.
- All numbers must be computed from disk. No estimates.
- Never use md.detail=True for a whole 4 MB .text scan. Use disasm_lite or 64 KB chunks and release objects.
- Do not edit any CR file, gate file, FACT_INDEX or any path outside _r362/cardA.
- Final response must be a short summary with the verdict, key numbers, artifact paths and actual turns used.
