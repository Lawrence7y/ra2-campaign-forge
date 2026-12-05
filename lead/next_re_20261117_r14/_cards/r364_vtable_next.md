# R364 Card A · next non-Blitter RTTI layout classes

Role: executor. Requested budget: 80 turns. Work only on t628 static evidence. Do not launch gamemd.exe and do not perform any dynamic inference.

Question to answer: among the next lexicographic non-Blitter classes after the R363 sampled A1/A2/A3 in the 844-record pool, does any class realize the conventional MSVC layout where the dword at vtable VA minus 8 equals the class COL VA and the dword at vtable VA minus 4 equals the RTTI type descriptor VA?

Observation that distinguishes the hypotheses: H1 requires exact equality of both metadata dwords in the PE window at the candidate vtable, vfunc words matching recorded vtable slots, and nonzero exact operand xrefs to the metadata addresses. H0 is supported when all sampled classes have neither equality and no coherent xref pattern. H2 applies when evidence is incomplete or ambiguous.

Inputs:
1. Read out/reverse/symbols.json and the R363 Card A files under _r363/cardA. Recompute the selection rule from bytes; do not copy R363 numbers as facts.
2. Reproduce the selection rule: parse class records with class name, col_va, type_descriptor_va and vtable_va; exclude names containing Blit case-insensitively; keep records where all three VAs are valid integers and vtable_va maps inside a readable PE section. Sort remaining names lexicographically and record total, excluded, invalid and qualifying counts and the first ten names. Exclude the R362 control and the R363 A1/A2/A3 names, then select the next four classes in that sorted order as candidates B1, B2, B3 and B4. If fewer than four qualify, select all available and state why.
3. For each candidate and for R363 A1 as control, map vtable VA to file offset with pefile. Dump the 40-byte window from vtable_va minus 16 through vtable_va plus 24; print bytes in hex and decode dwords at vt-16, vt-12, vt-8, vt-4, vt+0, vt+4, vt+8, vt+12, vt+16 and vt+20.
4. Build an equality table for vt-8 versus col_va and vt-4 versus type_descriptor_va using exact integer equality. Print up to five recorded vfunc words against vt+0 onward. Mark each comparison pass or fail.
5. For exact operand xrefs, scan .text linearly with capstone disasm_lite in chunks no larger than 64 KB; never use md.detail=True on the whole section. For each candidate count exact operand references to vt-8, vt-4, col_va, type_descriptor_va, vtable_va, the first five vfunc addresses, plus a fake key equal to vtable_va XOR 0xA5A5A5A5 and 0xDEADBEEF as negative controls. Record instruction address, bytes, mnemonic and operand text for every hit up to the first 20 per target. State whether a positive control is present.
6. Include self tests: PE mapping acceptance for each vtable and rejection one byte past the section end; byte roundtrip of dumped offsets against decode buffer; disasm_lite positive and fake-target negative controls; byte-hit to detail-disassembly roundtrip on any nonzero xref address and note if there are none. Note that capstone 5.0.7 disasm_lite yields four-tuples (addr, id, mnemonic, op_str) and unpack accordingly; getting this wrong produced a known false verdict in R363 and must not recur.

Deliverables under _r364/cardA:
- verify_layout.py with all logic and both positive and negative controls.
- evidence.txt containing selection output, all five 40-byte windows, dword tables, equality tables, vfunc checks, all xref counts, sample hit instructions, self tests, sha256 of gamemd.exe and sha256 of symbols.json.
- vtable_layout.json with machine-readable results for all four candidates plus the R363 A1 control.
- report.md with VERDICT H1, H2 or H0, the reason, the exact observed numbers and the actual turn count used.

Discipline:
- One script command must produce the full evidence bundle. Do not spend turns on single-point probes.
- All numbers must be computed from disk. No estimates.
- Never use md.detail=True for a whole 4 MB .text scan. Use disasm_lite or 64 KB chunks and release objects.
- Do not edit any CR file, gate file, FACT_INDEX or any path outside _r364/cardA.
- Final response must be a short summary with the verdict, key numbers, artifact paths and actual turns used.
