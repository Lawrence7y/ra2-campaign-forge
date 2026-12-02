# R293F Audit - deepseek - audit - 50 turns

Read-only cross-family audit on t628. Never start gamemd.exe. Never inspect harness source, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. No backticks anywhere. Write only under /home/t628/projects/ra2-campaign-forge/_r293/r293f/audit. Use ONE Python command emitting all evidence, statistics, positive controls, negative controls and self-checks in one pass. Request 50 turns and deliver once complete.

Audit these specific claims from the two hy4flash-free execution cards. Do not trust their self-reported PASS or FAIL. Recompute everything from raw bytes, the instruction TSV and symbols.json.

Claim A1: The six vtable installs at 0x4f7818, 0x6af37e, 0x6af45c, 0x6b6fbc, 0x7b1ae1, 0x7b27b1 have raw bytes c74638c4a57e00, c746382c327f00, c746382c327f00, c74638b4367f00, c746383c7a7f00, c746383c7a7f00 respectively.
Claim A2: Their immediates map by RTTI vtable_va to VectorClass of TagClass = 0x7ea5c4, DynamicVectorClass of SlaveControl = 0x7f322c, DynamicVectorClass of SpawnControl = 0x7f36b4, VectorClass of WinsockBufferType = 0x7f7a3c.
Claim A3: 0x5f1960 loads [esi+0x38] into ecx, calls virtual slot dword ptr [ecx] with push 1, then writes zero to [esi+0x38]. No vtable-installing function among the six is 0x5f1960 itself or any of its six direct E8 callers. Card A verdict that +0x38 pointee class and ownership stay statically undecided is correct.
Claim B1: Constructor 0x555da0 calls base constructor 0x48e740 at 0x555dbe with bytes e87d89f3ff and installs vptr 0x7ed0a4 at 0x555e23 with bytes c706a4d07e00.
Claim B2: Destructor 0x556520 installs the same vptr at 0x556523 with bytes c706a4d07e00 and calls shell 0x490400 at 0x556529 with bytes e8d29ef3ff.
Claim B3: The constructor and destructor are not byte-level mirrors. They share only the vptr slot at displacement 0; constructor-only stores occupy displacements 0x188 through 0x1b0.
Claim B4 correction: The three true E8 call sites targeting 0x555da0 are 0x544f74 bytes e8270e0100, 0x54508f bytes e80c0d0100, 0x68c4e2 bytes e8b998ecff. The addresses 0x543264, 0x543487, 0x68dca2 in card B are wrong because their raw bytes are not E8 relative calls to 0x555da0. Verify the corrected call sites by scanning all E8 opcodes in .text and computing the target.

Data: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv, /home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json, /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe, image base 0x400000, text section at RVA 0x1000. Do not disassemble whole .text with detail=True.

Output: audit.py, audit.txt, summary.json with a verdict per claim and PASS/FAIL self-checks. Positive controls: raw bytes c706a4d07e00 at 0x556523 and e8d29ef3ff at 0x556529. Negative controls: a displacement written in neither constructor nor destructor, and a non-E8 byte sequence at the three card-B wrong addresses. State explicitly if any claim cannot be statically verified.
