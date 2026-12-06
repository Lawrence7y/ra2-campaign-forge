# R487 Card A · vtable slot 24 target dataflow and indirect call sites (80 rounds)

Game-code question: R486 proved that an installer at 0x4d2544 calls 0x4d2665 mov edx,[edi] then 0x4d266e call [edx+0x60], selecting the 25-entry table 0x7e8b38 slot 24 target 0x4d28d0. Is 0x4d28d0 merely a leaf getter/arithmetic helper, or a method that depends on the object slots installed by the eight sibling installer functions? Discriminating observation: exact field reads and writes in 0x4d28d0, its argument shape, and all static direct/indirect references to 0x4d28d0 and to displacement 0x60 indirect calls across .text.

Environment: t628 static-only. EXE /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe, image base 0x400000, pefile + python3-capstone. Never start gamemd.exe. Memory hard limit: full-.text linear scans with disasm_lite in <=64KB chunks only; detail=True only on individually selected addresses; never bulk detail=True.

Deliverable: write /home/t628/projects/ra2-campaign-forge/_r487/cardA/forensic.py, evidence.json, summary.md. One consolidated Python run emits all evidence plus self-tests and positive/negative controls; no one-off probes. Script rerunnable and self-checking. No backticks in summary.md. All numbers measured.

Required evidence:
1. Disassemble detail=True 0x4d28d0 through its first ret, with raw bytes, mnemonics, operands, and a compact control-flow summary. Report every memory access with base register and displacement. Explicitly report whether it reads or writes [ecx+0], [ecx+4], [ecx+8], [ecx+0xc], or [ecx+0x34], [ecx+0x38], and whether it modifies its caller object slot.
2. For all 31 method targets from the two tables at 0x7e8b38 and 0x7e8b1c, compute target uniqueness and report which targets are byte-identical in their first 12 instructions to 0x4d28d0 or to a generic get/set pattern. Do not guess class names.
3. Full .text linear scan with disasm_lite in <=64KB chunks: count and list call sites for (a) direct E8 call to 0x4d28d0, (b) call [reg+0x60] where the register is loaded from a dword whose static value is one of the eight installer object bases or one of the four table pointers, (c) all call [reg+0x60] with the source register name. For each indirect candidate within 8 instructions before it, report whether mov reg,[reg] is present and its base register. Include a resync coverage statement per chunk: start VA, end VA, instruction count, resync count.
4. Search all raw file dwords equal to 0x4d28d0 and all lea/push/mov immediates equal to 0x4d28d0 in disasm_lite; report section names and addresses. Positive control: a known method with nonzero direct or absolute reference count measured by the same script. Negative control: 8 random .text addresses verified to have zero E8/dword references.
5. Final verdict: strongest statically supported role of 0x4d28d0 and how it is reached; state exactly what remains undecidable without runtime object identity or alias analysis.

Do not touch any file outside _r487/cardA. No source of harness/server.py, re_guardian.py, re-tool, COMPACT_STATE slots, or st_mtime_ns.
