# R321 Card B: Retry allocator caller chains and argument provenance

Task ID: R321B
Role: static-executor
Requested rounds: 80 (deliver as soon as reproducible evidence is obtained)

Question: allocator 0x7c9442 has exactly two inbound E8 call sites at 0x7c8e1d and 0x7c943a, both pushing dword ptr [esp+8]. Candidate H1: both call sites belong to one enclosing routine with a shared stack frame, so the size argument has a single origin and the two sites are alternative retry branches. Candidate H2: the two call sites belong to two distinct enclosing routines with independent callers and different argument origins.

Discriminating observation: one command must output all of the following. First, linear disassembly with bytes from 0x7c8d80 through 0x7c8f20 and from 0x7c9380 through 0x7c9470, covering both call sites and their surrounding pushes, stack-frame setup and prologues. Second, for each call site, the nearest preceding ret, int3 or 0xcc padding and the nearest following ret, establishing the enclosing routine boundaries. Third, all raw E8 and E9 xrefs to each recovered enclosing routine start address across the whole .text section, plus all call sites to 0x7c9442 itself. Fourth, for each of the two call sites, trace the origin of the value at esp+8 by listing the preceding 40 instructions and identifying where that stack slot is written, whether from a caller argument, an immediate or a register derived from another global. Fifth, the full first 80 bytes of 0x7c9442 with byte sequence and stack slot usage. Sixth, positive and negative controls.

Target: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe x86 PE, ImageBase 0x400000, .text VA 0x401000 raw 0x1000 virtual size 0x3df38d raw size 0x3e0000. Use pefile for sections and capstone CS_MODE_32.

Use capstone disasm_lite for any scan wider than 64KB. Only open detail=True on a handful of hit windows to verify operand semantics. Never call md.disasm() on the whole .text with detail=True. All scripts in /home/t628/projects/ra2-campaign-forge/_r321/cardB/ and must carry positive and negative controls. All numbers must be measured, never estimated.

Deliverables in _r321/cardB/: evidence.py, evidence.json, AUDIT.md, run_output.txt. One command from evidence.py must output every anchor, hash, token row, xref, instruction row and control result. Report the exact invocation and complete output. No backticks in card or report.

Positive controls: known E8 at 0x7c944d targeting 0x7c946e, known E8 at 0x7c9484 targeting 0x7cfb13, known bytes 837c2404e0 at 0x7c9442. Negative controls: fake call target 0x7c9443, fake enclosing start 0x7c8d81.
