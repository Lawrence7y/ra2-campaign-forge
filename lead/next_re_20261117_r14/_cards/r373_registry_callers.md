# R373 Card A - registry consumer call sites and enclosing functions

Role: executor. Requested budget: 80 turns. Work only on t628 static evidence. Do not launch gamemd.exe and do not perform any dynamic inference. Do not investigate harness, re-tool, server, guardian, cancel history, timestamps, or control-character censuses.

Question to answer: which static code routines reach the callback registry consumer loop at 0x7cbe56 and the forward loop at 0x7cbede, and does each caller supply a process-state-dependent argument that could decide which code VAs are appended to the registry?

Hypotheses and distinguishing observations:
H1 staged call chain: exact E8 or indirect call xrefs reach the consumer loops from more than one function-shaped region, and their argument setup differs in a byte-decodable way such as zero versus nonzero register, global load, or imported API result.
H2 single owner: all direct xrefs to the consumer loops originate from one ret-bounded region with one stable argument shape.
H3 inconclusive: instruction boundaries, PE mapping, or call-target decoding cannot be reproduced from bytes.
Decide by exact integer address, little-endian bytes, decoded operands, and bounded linear disassembly only. Do not claim runtime call order or that the registry is a vtable.

Inputs and required method:
1. Write one self-contained script verify_registry_callers.py under _r373/cardA. Run it once with a bounded timeout so it prints and writes all evidence in a single pass. Load ra2bench/gamemd.exe with pefile; record sha256, size, image base, section table, capstone and pefile versions. Map VA to file offset with virtual-size and raw-size bounds and reject any VA one byte past a section end. Never use md.detail=True on the whole text section. Use disasm_lite in chunks no larger than 64 KB with at least 32-byte overlap and address deduplication; assert tuple arity for capstone 5.0.7. Open detail=True only on final small windows of at most 256 bytes.
2. Enumerate every exact E8 call and every register or memory indirect call whose computed target is any address inside a bounded consumer window 0x7cbe40..0x7cbef0 or exact targets 0x7cbe56, 0x7cbede. Include raw E8 scan candidate computation from little-endian rel32 and disasm_lite confirmation. Deduplicate by address and state any disagreement between raw and decoded scans with exact addresses.
3. For every confirmed caller, decode a backward window of at most 256 bytes with detail=True and list push or mov argument setup instructions before the call, followed by the post-call test or branch shape. Classify argument shape as zero, nonzero immediate, register-derived, global-load, API-result-derived, or unknown. Enumerate all distinct shapes with counts.
4. Determine enclosing function-shaped regions for each caller and each consumer target using a byte-resynchronized bounded scan of at most 64 KB around the area: collect ret, E8 call, E9 jump, and indirect transfer edges. Report nearest preceding ret boundary and nearest following ret boundary for each address. Do not assert a real function unless boundaries are consistent.
5. Positive controls must pass: the consumer loop bytes at 0x7cbe56, 0x7cbe6d, 0x7cbe73, 0x7cbee4 must be found with exact byte sequences; a known E8 call into this area must be found if present. Negative controls must give zero exact operand hits: 0x7cbe55, 0x7cbedb, 0xdeadbeef, and fake symbol R373_FAKE_REGISTRY_CALLER_SYMBOL. Also verify that an off-by-one VA one byte past a mapped section end is rejected.
6. Crosscheck symbols.json for exact scalar hits and vfunc membership of every unique caller target and argument global. Report exact counts; absence from symbols.json is not evidence against vtable or object-model status.
7. Print sum invariants tying together every count: raw candidates, decoded callers, classified argument shapes, distinct enclosing regions, positive controls, negative hits, rejected mapping controls, and symbol counts. All PASS or explicitly FAIL.

Deliverables under _r373/cardA: verify_registry_callers.py, evidence.py, evidence.txt, result.json, SUMMARY_A.md. SUMMARY_A.md must state one verdict among H1, H2, H3, list the strongest exact byte evidence, list any missing evidence if H3, and record the actual harness turn count. Do not modify any file outside _r373/cardA and _r373 shared artifacts.
