# R293BA Card B - hy4flash-free - exec - 80 turns

Static-only independent forensic task on t628. Do not start gamemd.exe. Do not inspect harness, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Do not use backticks anywhere in scripts, card text, or evidence. Write only under /home/t628/projects/ra2-campaign-forge/_r293/r293ba/cardB. Use ONE Python command to emit all evidence, statistics, positive and negative controls, and self-checks in a single pass. Request 80 turns and deliver as soon as reproducible.

Question: Does gamemd.exe contain RTTI metadata that names the class owning the vftable at 0x7e1964, and can we bound its object size from constructor field writes? Distinguishing observation: a Complete Object Locator whose pvf table equals 0x7e1964 yields a TypeDescriptor name; constructor writes to this+0x5518 or similar large offsets would bound object size, whereas absence of such RTTI or writes leaves the class UNDETERMINED.

Baseline:
- ra2bench/gamemd.exe sha256 must equal 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- out/reverse/symbols.json present but treat as only a secondary cross-check.
- PE ImageBase 0x400000, .text VA 0x401000 off 0x1000, .rdata VA 0x7e1000 off 0x3e1000.

Deliver all of the following in one script and one output file cardB.txt:
B1. Independently parse MSVC RTTI Complete Object Locators (COL: signature=0, offset=4, cdOffset=8, pTypeDescriptor=0xc, pClassHierarchyDescriptor=0x10) from raw image. Find all COLs whose pVFTable equals 0x7e1964 or falls in 0x7e1964..0x7e1a3c. For each hit print COL VA, all fields, TypeDescriptor name bytes decoded, and whether pVFTable exactly equals 0x7e1964.
B2. If no COL points to 0x7e1964, report that as the result and quantify how many COLs were scanned and how many point to nearby VAs in 0x7e1900..0x7e1b00. Do not fabricate a name.
B3. Search insn.tsv for memory writes whose destination base is a likely this pointer (esi/ecx/eax) plus displacement >= 0x5000, in the functions that construct 0x7e1964 (known candidate sites 0x40d1b2, 0x40d295, 0x5bda4a, 0x5be0ad from prior evidence; re-derive at least two from raw scan of imm32 0x7e1964). Report the largest displacement observed per constructor and the instruction bytes.
B4. Cross-check symbols.json for any symbol names near 0x7e1964 or the constructor function starts; report only exact matches, no fuzzy guesses.
B5. Positive control: reproduce at least 5 known RTTI names from any COL in the image using the same parser (so the parser is proven capable). Negative control: search for COL with pVFTable = 0x7e1965 (misaligned) and report hits.
B6. Print self-check PASS/FAIL lines and sha256 of gamemd.exe, symbols.json, and cardB.py. Final files _r293/r293ba/cardB/EVIDENCE_R293BA.md and cardB.txt.
