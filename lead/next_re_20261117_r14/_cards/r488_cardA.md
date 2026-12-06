# R488 Card A · classify remaining 0x7e8b1c vtable slot bodies (80 rounds)

Game-code question: R486/R487 classified 0x7e8b1c slots 0-2 as IUnknown style thunks and slots 7-9 as reset/constant stubs, but the remaining slots are not individually classified. Are they mostly constant stubs, reset helpers, or real methods with field reads/writes? Discriminating observation: for each slot target, disassemble the entry through its first ret (bounded) with detail=True, list raw bytes, and record field reads/writes, branches, immediate returns, and tail jumps. A sub esp,4 plus jmp pattern is a thunk; mov eax,imm plus ret is a constant stub; field access or a conditional branch is a real method or reset helper.

Environment: t628 static-only. EXE /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe, image base 0x400000, pefile + python3-capstone. Never start gamemd.exe. Memory hard limit: full-.text linear scans with disasm_lite in <=64KB chunks only; detail=True only on individually selected addresses; never bulk detail=True.

Deliverable: write /home/t628/projects/ra2-campaign-forge/_r488/cardA/forensic.py, evidence.json, summary.md. One consolidated Python run emits all evidence plus self-tests and positive/negative controls; no one-off probes. Script rerunnable and self-checking. No backticks in summary.md. All numbers measured. Request 80 rounds explicitly in the task header.

Required evidence:
1. Independent PE sha256/size, ImageBase, section table and VA to raw mapping. Dump the 25 dwords at table 0x7e8b1c and confirm the first three targets are 0x4105e0/0x4105f0/0x410600 and that slot 6 is 0x800768, an out-of-.text outlier.
2. For each of the 25 target addresses that lie in .text, disassemble from the target through the first ret, capped at 64 instructions or 512 bytes, detail=True on that single address only. Record start VA, raw bytes, instruction count, ending mnemonic, all memory accesses with base register and displacement, all conditional/unconditional jumps, all arithmetic on esp or stack-memory arguments, and whether the body matches thunk, constant stub, reset helper, or real method. Do not guess class names.
3. Cross-check all 25 target addresses for byte-identical first 12 instruction sequences. Report equivalence classes and slot membership. Also report which targets are shared with the 0x7e8b38 table, using only the dwords measured by this script.
4. Positive and negative controls: the known thunk 0x4105e0 must be classified thunk; the known constant stub 0x410300 must be classified constant stub; offsets +1/+2 from each target, one altered last byte, and deadbeef dword searches must yield zero valid classifications. Any failed control must be reported honestly.
5. Final verdict: counts per classification, the actual bodies of previously unclassified slots, and exactly what remains undecidable statically.

Do not touch any file outside _r488/cardA. No source of harness/server.py, re_guardian.py, re-tool, COMPACT_STATE slots, or st_mtime_ns.
