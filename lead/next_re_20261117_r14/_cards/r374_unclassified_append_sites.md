# R374 Card A - unclassified callback-registry append sites

Role: executor. Requested budget: 80 turns. Work only on t628 static evidence. Do not launch gamemd.exe and do not perform any dynamic inference. Do not investigate harness, re-tool, server, guardian, cancel history, timestamps, or control-character censuses.

Question to answer: R373 classified 37 of 337 calls to registry helpers 0x7c970c / 0x7c978a as unclassified. Are these true append sites with a statically decodable argument source, or are they a distinct calling convention or thunk pattern that does not append a code VA?

Hypotheses and distinguishing observations:
H1 stack-slot argument: each unclassified site still supplies a valid argument through a preceding push or a stack slot that can be decoded in a bounded backward window; R373 simply missed it because of a short window or register tracking limit.
H2 mixed or no argument: unclassified sites have no explicit argument setup and follow a fixed thunk shape such as call 0x7c978a followed immediately by pop ecx and ret, meaning the helper consumes a caller stack slot that is not a freshly established code VA. At least two distinct byte-level shapes exist among the 37.
H3 inconclusive: capstone boundary or PE mapping cannot reproduce the argument source.
Decide by exact instruction address, little-endian bytes, decoded operands, and bounded linear disassembly only. Keep absolute VA and RVA interpretations separate. Do not claim runtime values or object identity.

Inputs and required method:
1. Read /home/t628/projects/ra2-campaign-forge/_r373/cardB/result.json and extract all 37 unclassified call sites, 4 register_derived sites, and the 1 direct 0x7c970c call. Write one self-contained script verify_append_unclassified.py under _r374/cardA. Run it once with a bounded timeout so it prints and writes all evidence in a single pass.
2. Load ra2bench/gamemd.exe with pefile; record sha256, size, image base, section table, capstone and pefile versions. Map VA to file offset with virtual-size and raw-size bounds and reject any VA one byte past a section end. Never use md.detail=True on the whole text section. Use detail=True only on bounded windows of at most 512 bytes per site.
3. For each unclassified site, decode a backward window of at most 512 bytes ending at the call, with byte-resynchronized starts at the preceding ret, int3, or 8 aligned candidate starts. List all instructions that write esp-relative stack slots or push values within the 16 instructions before the call, plus the first 8 instructions after the call. Classify argument shape as push_imm, push_reg, mov_stack_slot, global_load, api_result, no_explicit_argument, or unknown.
4. Deduplicate all distinct byte shapes in a 32-byte window ending at the call site. Report count per exact shape and call addresses per shape. Highlight any shape repeated five or more times.
5. For register_derived sites with value 0x7fff, decode the exact source instruction sequence and state whether the pushed register is derived from a stack slot, global, or immediate. Do not infer runtime values.
6. For each site where a concrete 32-bit value can be decoded, test whether it maps to .text as an absolute VA and whether it would map under RVA interpretation. Report section, file offset, first 16 bytes, and rejected controls.
7. Positive controls must pass: exact helper body bytes ff742404e879ffffff at 0x7c978a, exact helper tail at 0x7cbee4 if present, exact unclassified site bytes at 0x725306 e87f440a0059c3, exact site 0x7b00df e8a696010059c3, exact site 0x41cbba e8cbcb3a0083c404. Negative controls must give zero exact operand hits: 0x7c970d, 0x7c978b, 0xdeadbeef, and fake symbol R374_FAKE_UNCLASSIFIED_SYMBOL. Also verify an off-by-one VA one byte past a mapped section end is rejected.
8. Crosscheck symbols.json for exact scalar hits and vfunc membership of every decoded concrete value. Report exact counts; absence from symbols.json is not evidence against vtable or object-model status.
9. Print sum invariants tying together every count: unclassified sites, decoded classes, exact shapes, register-derived sources, mapping controls, positive controls, negative hits, rejected mapping controls, and symbol counts. All PASS or explicitly FAIL.

Deliverables under _r374/cardA: verify_append_unclassified.py, evidence.py, evidence.txt, result.json, SUMMARY_A.md. SUMMARY_A.md must state one verdict among H1, H2, H3, the strongest exact byte evidence, any missing evidence if H3, and the actual harness turn count. Do not modify any file outside _r374/cardA and _r374 shared artifacts.
