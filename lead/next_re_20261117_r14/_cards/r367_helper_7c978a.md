# R367 Card B - shared helper 0x7c978a body and caller boundaries

Role: executor. Requested budget: 80 turns. Work only on t628 static evidence. Do not launch gamemd.exe and do not perform any dynamic inference.

Question to answer: R366 and the lead correction found a shared helper at 0x7c978a, with 27 unique calls inside the 24 thunk caller windows and 16 strict push thunk, call helper, pop ecx, ret sequences globally. Decode the helper body byte-exactly and classify those calls and strict sequences by caller function boundary. Do not claim run-time object identity.

Observations that distinguish hypotheses: H1 one shared helper entry with stable stack-argument ABI requires a single decoded prologue and indirect call path through the pushed thunk argument, and all strict sequences share one helper target and epilogue. H2 multiple helper entries or variants requires distinct entry points or distinct stack offsets among the 27 calls. H3 inconclusive requires that caller boundaries cannot be located byte-exactly. Decide by exact bytes and decoded operands only.

Inputs:
1. Write one self-contained script verify_helper_7c978a.py under _r367/cardB. Load ra2bench/gamemd.exe with pefile and out/reverse/symbols.json; compute both sha256; record image base, sections, capstone version and pefile version. Map VA to file offset with bounds and reject one byte past section end. Dump 256 bytes at 0x7c978a and disassemble only that small range with detail=True, printing address, bytes, mnemonic and operands. Never use md.detail=True on the whole 4 MB text section.
2. Reproduce independently the R366 exact counts with one linear disasm_lite pass over .text in chunks no larger than 64 KB with overlap and address deduplication. Capstone 5.0.7 disasm_lite yields four-tuples; unpack accordingly and assert tuple arity. Report total instructions, exact refs to 0x7b46f0 split call 766, jmp 25, push 1, and fake targets 0x7b46f0 XOR 0xA5A5A5A5 and 0xDEADBEEF with zero hits.
3. Reproduce the 24 thin thunks as mov ecx,global plus E9 to 0x7b46f0, and the 24 push-immediate address sites to those thunks. Then find all exact calls to 0x7c978a anywhere in .text and all strict sequences of push one of the 24 thunk addresses, call 0x7c978a, pop ecx, ret by decoded adjacent instructions with byte-slice roundtrip. Report 27 unique in-window calls and 16 strict sequences if they reproduce; if not, print exact discrepant numbers and continue with observed values.
4. For every call to 0x7c978a and every strict sequence, locate the containing function boundary by scanning the decoded instruction list backward to the nearest ret followed by alignment or int3, and forward from the call to the next ret, with a hard window of 4096 bytes. Print boundary start VA, boundary end VA, exact call VA, pushed thunk VA when present, and exact 32 bytes at the boundary start. If a boundary is ambiguous, say so per site.
5. Cross-check caller boundary starts against symbols.json class vfuncs lists and against vtable slot dwords. For each boundary start, print exact matching class names and vtable VAs, or state unresolved. Do not infer object identity from a name alone.
6. Classify each site with exact rules: shared if helper target is 0x7c978a and boundary contains at least two different pushed thunk values; unique if exactly one pushed thunk value in that boundary; helper_variant if target differs from 0x7c978a; inconclusive if no boundary. Print full classification table and counts, plus verdict H1, H2 or H3 by the observed structure.
7. Self tests: disasm_lite tuple arity; positive control that calls to 0x7c978a exist; both fake helper target dwords impossible to decode as exact operand zero; PE mapping acceptance for every printed window and rejection one byte past section end; byte-to-detail roundtrip on the helper window and every boundary window; and assertion that reproduced call plus jmp plus push to 0x7b46f0 equals 792.

Deliverables under _r367/cardB:
- verify_helper_7c978a.py with all logic, positive controls and negative controls.
- evidence.txt containing both input hashes, helper byte dump and decoded body, reproduced counts and fake controls, thunk and call-site tables, all boundary windows, vfunc cross-check table, classifications, self tests, capstone and pefile versions.
- helper_7c978a.json machine-readable with verdict, reason, every count, helper body instruction list, all sites and classifications.
- report.md with VERDICT, reason, exact observed numbers, artifact paths and actual turns used.

Discipline:
- One script command must produce the complete evidence bundle. Do not spend turns on single-point probes.
- All numbers must be computed from disk. No estimates.
- Never run md.detail=True on the whole 4 MB text section.
- Do not edit any CR file, gate file, FACT_INDEX or any path outside _r367/cardB.
- Final response must be a short summary with the verdict, key numbers, artifact paths and actual turns used.
