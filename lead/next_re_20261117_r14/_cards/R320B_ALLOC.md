# R320 Card B: Shared retry allocator argument flow

Task ID: R320B
Role: static-executor
Requested rounds: 80 (deliver as soon as reproducible evidence is obtained)

Question: allocator 0x7c946e has a small path and a large path. Candidate H1: both paths converge on a tail call to 0x7c9442 with the original size in a consistent argument position, making 0x7c9442 the shared retry allocator; Candidate H2: only one path reaches 0x7c9442 or the argument positions differ.

Discriminating observation: one single command must output the full disassembly rows from 0x7c946e through its ret, all E8 call sites inside that body with target bytes and resolved target, exact byte sequences from the last 24 bytes before each call to 0x7c9442, the first 40 bytes of body 0x7c9442 with stack slot usage, all raw E8 and E9 rel32 xrefs to 0x7c9442 across .text, and a comparison of register or stack argument setup at each call site.

Target: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe x86 PE, ImageBase 0x400000, .text VA 0x401000 raw 0x1000 virtual 0x3df38d raw size 0x3e0000. Use pefile for sections and imports.

Use capstone disasm_lite for any scan wider than 64KB. Only open detail=True on a handful of hit windows. Never call md.disasm() on the whole .text with detail=True. All scripts in /home/t628/projects/ra2-campaign-forge/_r320/cardB/ and must carry positive and negative controls. All numbers must be measured, never estimated.

Deliverables in _r320/cardB/: evidence.py, evidence.json, AUDIT.md, run_output.txt. One command from evidence.py must output every anchor, hash, token row, xref, instruction row and control result. Report the exact invocation and complete output. No backticks in card or report.

Positive controls: known E8 at 0x7c9484 to 0x7cfb13 and known token a184c58700c3 at 0x7cf762. Negative controls: fake call target 0x7c9443 and fake token 0x87c585.
