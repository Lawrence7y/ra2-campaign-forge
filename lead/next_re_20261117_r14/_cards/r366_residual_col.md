# R366 Card A - residual 88 RTTI COL aliases

Role: executor. Requested budget: 80 turns. Work only on t628 static evidence. Do not launch gamemd.exe and do not perform any dynamic inference.

Question to answer: in R365, 866 of 954 parsed class records had vt-4 exactly equal to their recorded col_va (H2 chain), while 88 records still had col+12==td and td+0==type_info_vftable but vt-4 pointed at a different COL-shaped address. What are those 88 records, what exact dwords sit at vt-4, and are those dwords valid COL addresses of other class records in symbols.json (aliases), or unrecorded COL-like structures?

Observations that distinguish hypotheses: H1 aliasing requires that every residual vt-4 dword equals the col_va of some other class record whose own col+12 and td+0 fields pass the H2 chain; H2 partial alias requires a strict subset; H3 orphan requires zero membership in recorded COL values. Each test uses exact integer equality against little-endian dwords read through pefile VA mapping, never symbol names.

Inputs:
1. Write one self-contained script verify_residual_col.py under _r366/cardA. Load out/reverse/symbols.json and ra2bench/gamemd.exe with pefile; compute sha256 for both; record image base, section table and capstone version. Map VA to file offset with virtual-size and raw-size bounds and reject one byte past section end. Never use md.detail=True on a whole section; use disasm_lite in chunks no larger than 64 KB if any scan is needed and only open detail on individual addresses.
2. Recompute the full selection from disk: 988 raw class records, parseable vt/col/td records, mapped-valid records, and the R365 equality counts vt-4==col, col+12==td, td+0==vftable and their triple overlap. Do not copy counts from prior rounds or reports.
3. Enumerate every residual record that passes col+12==td and td+0==vftable but fails vt-4==col. For each, print its class name, vt, recorded col, td, the exact dword at vt-4 and at vt-8, the bytes of a 32-byte window at vt-16 and a 32-byte window at its vt-4 address, and pass/fail flags for whether the dword at vt-4 has col+12==td_of_some_record and td+0==vftable.
4. Build the set of all recorded col_va values among all valid records and among the 866 H2-pass records. Count, with exact integers, how many residual vt-4 dwords are members of each set. For each matching alias, print the owning class record name, its vt, its col, its td, and whether that owner itself passes H2. For non-members, print the VA, section, and whether that address could be mapped at all.
5. Search the entire raw file for little-endian dword occurrences of each distinct residual vt-4 value, reporting up to eight hits per value with section, VA, file offset and capped total up to 2000. Classify hits as structural metadata slot, code operand in .text, or ambiguous data. Do not claim run-time identity.
6. Self tests: PE mapping acceptance for every dumped window and rejection one byte past section end; byte-to-dword roundtrip on every window; a synthetic positive control taking a known H2-pass record vt-4 and verifying it equals that record col; a fake dword equal to residual vt XOR 0xA5A5A5A5 that must match zero class COL values; and a denominator assertion that pass plus residual plus any failing-chain records equals valid records.

Deliverables under _r366/cardA:
- verify_residual_col.py with all logic, positive controls and negative controls.
- evidence.txt containing both input hashes, selection counts, R365 equality recomputation, every residual record with byte windows, alias-membership counts and owner records, raw dword hit tables, self tests and capstone version.
- residual_col.json machine-readable with verdict H1, H2 or H3, reason, every count and every residual record.
- report.md with VERDICT, reason, exact observed numbers, artifact paths and actual turns used.

Discipline:
- One script command must produce the complete evidence bundle. Do not spend turns on single-point probes.
- All numbers must be computed from disk. No estimates.
- Never run md.detail=True on the whole 4 MB text section.
- Do not edit any CR file, gate file, FACT_INDEX or any path outside _r366/cardA.
- Final response must be a short summary with the verdict, key numbers, artifact paths and actual turns used.
