# R366 Card B - callers of the 24 E9 thin thunks

Role: executor. Requested budget: 80 turns. Work only on t628 static evidence. Do not launch gamemd.exe and do not perform any dynamic inference.

Question to answer: R365 found 25 jmp references to slot-clear primitive 0x7b46f0, of which 24 are isolated mov ecx,global plus E9 thunks. Where are those 24 thunks called from, which global ecx bases do they load, and can their static role be classified from bytes alone?

Observations that distinguish hypotheses: H1 shared virtual dispatch helper requires that multiple distinct global bases feed thunks whose callers use a common calling pattern; H2 distinct per-object wrappers requires that each thunk has a unique global base and unique caller context; H3 inconclusive requires that callers cannot be located byte-exactly. Test by exact operand text and byte windows, not run-time inference.

Inputs:
1. Write one self-contained script verify_thunk_callers.py under _r366/cardB. Load ra2bench/gamemd.exe with pefile; compute sha256; record image base, sections and capstone version. Use one linear disasm_lite pass over .text in chunks no larger than 64 KB with overlap and address deduplication. Capstone 5.0.7 disasm_lite yields four-tuples; unpack accordingly and assert tuple arity. Never use md.detail=True on the whole section.
2. Reproduce the 792 exact-operand references to 0x7b46f0 and the mnemonic split call 766, jmp 25, push 1. Include fake targets 0x7b46f0 XOR 0xA5A5A5A5 and 0xDEADBEEF as negative controls with zero exact hits.
3. For each of the 24 thin thunks, print its start VA, exact bytes, the global address loaded into ecx and the target distance. Use targeted detail disassembly of at most 128 bytes before the thunk start, with byte-slice roundtrip against the raw file. Search all decoded instructions for E8 or FF /2 exact-target references to each thunk start. Report exact call-site VAs, call encoding, and up to 96 bytes of context before each caller.
4. For every distinct global ecx base, search the raw file for its little-endian dword occurrences and report up to eight hits with section, VA, file offset and capped total. Check whether the base lies in .data or .bss-like virtual region and whether symbols.json resolves a name; state explicitly when unresolved.
5. Classify each thunk using exact rules: shared if it has at least two distinct exact callers and its global base appears in another thunk; unique if exactly one exact caller and unique base; orphan if no exact caller. Print the full classification table. Do not infer run-time identity or object type.
6. Self tests: disasm_lite tuple arity; positive control that call references to 0x7b46f0 exist; both fake targets zero; PE mapping acceptance for each window and rejection one byte past section end; byte-to-detail roundtrip on every printed window; and assertion that call plus jmp plus push equals the reproduced total.

Deliverables under _r366/cardB:
- verify_thunk_callers.py with all logic, positive controls and negative controls.
- evidence.txt containing input hash, reproduced counts and fake controls, full thunk table, call-site table with byte windows, global-base dword hit tables, classification table, self tests and capstone version.
- thunk_callers.json machine-readable with verdict H1, H2 or H3, reason, every count, all 24 thunks, call sites and classifications.
- report.md with VERDICT, reason, exact observed numbers, artifact paths and actual turns used.

Discipline:
- One script command must produce the complete evidence bundle. Do not spend turns on single-point probes.
- All numbers must be computed from disk. No estimates.
- Never run md.detail=True on the whole 4 MB text section.
- Do not edit any CR file, gate file, FACT_INDEX or any path outside _r366/cardB.
- Final response must be a short summary with the verdict, key numbers, artifact paths and actual turns used.
