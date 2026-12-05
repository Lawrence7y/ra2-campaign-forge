# R365 Card B · tail-call classification of jmp and push references

Role: executor. Requested budget: 80 turns. Work only on t628 static evidence. Do not launch gamemd.exe and do not perform any dynamic inference.

Question to answer: among the 792 exact-operand references to the slot-clear primitive at 0x7b46f0 measured in R364, what are the 25 jmp references and the 1 push reference, and are the jmp sites tail-call continuations, thin thunks or data-like references? Can byte-level context distinguish them without claiming run-time identity?

Observation that distinguishes hypotheses: H1 tail-call continuation requires an E9 or EB jmp whose target is exactly 0x7b46f0, with the preceding instruction window ending in a normal function-tail setup and no intervening return. H2 thin-thunk/data-like requires short isolated jmp stubs or references where the surrounding bytes do not form a normal call-tail setup. H3 applies if the three reference kinds cannot be reproduced from bytes and disassembly.

Inputs:
1. Write one self-contained script verify_jmp_tailcall.py that loads ra2bench/gamemd.exe with pefile, computes its sha256, maps .text VA to file offset, and scans .text linearly with capstone disasm_lite in chunks no larger than 64 KB with 4 KB overlap and address deduplication. Never use md.detail=True on the whole section. Note that capstone 5.0.7 disasm_lite yields four-tuples (addr, id, mnemonic, op_str) and unpack accordingly; getting this wrong produced a known false verdict in R363 and must not recur.
2. Reproduce the R364 reference count to 0x7b46f0 with exact operand-text matching. Report the total and the mnemonic distribution call, jmp and push. Include a fake target equal to 0x7b46f0 XOR 0xA5A5A5A5 and 0xDEADBEEF as negative controls that must have zero exact-operand hits.
3. For every jmp and push site, open a targeted detail disassembly window of at most 96 bytes before and 32 bytes after the site using md.detail=True only on that small local slice. Print exact bytes, instruction address, mnemonic and operand text. Require that the window byte slice matches the raw file bytes at the mapped offset.
4. Classify each jmp by exact encoding family: E9 relative near jmp, EB relative short jmp, or other; record target distance and whether the immediately preceding decoded instruction is ret, nop, int3 or a normal arithmetic or stack instruction. Classify the push site by preceding and following decoded instructions. Do not infer run-time identity or object type.
5. Compute a provenance checksum for the R364 base_map.json under _r364/cardB and state whether its scan totals agree with the reproduced counts. If the file is missing or totals disagree, report that as an explicit mismatch and continue from bytes.
6. Self tests: PE mapping acceptance for each printed window and rejection one byte past section end; disasm_lite tuple arity assertion; positive control that call references exist; fake target negative controls equal zero; byte-to-detail roundtrip on every printed window; and an assertion that call plus jmp plus push equals the reproduced total.

Deliverables under _r365/cardB:
- verify_jmp_tailcall.py with all logic, positive controls and negative controls.
- evidence.txt containing input hash, reproduced counts, fake controls, every jmp and push detail window with byte match flags, classification table, provenance checksum comparison, self tests and capstone version.
- jmp_tailcall.json machine-readable with verdict H1, H2 or H3, reason, all 25 jmp sites, the 1 push site, classifications and window bytes.
- report.md with VERDICT, reason, exact observed numbers, artifact paths and actual turn count used.

Discipline:
- One script command must produce the full evidence bundle. Do not spend turns on single-point probes.
- All numbers must be computed from disk. No estimates.
- Never run md.detail=True on the whole 4 MB .text scan. Use disasm_lite or 64 KB chunks and release objects.
- Do not edit any CR file, gate file, FACT_INDEX or any path outside _r365/cardB.
- Final response must be a short summary with the verdict, key numbers, artifact paths and actual turns used.
