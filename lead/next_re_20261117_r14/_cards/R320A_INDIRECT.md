# R320 Card A: Indirect route to arena threshold setter

Task ID: R320A
Role: static-executor
Requested rounds: 80 (deliver as soon as reproducible evidence is obtained)

Question: setter 0x7cf768 writes global 0x87c584 but has zero raw E8 and E9 rel32 references. Candidate H1: its address is materialized as an immediate or pointer-table slot and reached via an indirect call or jump. Candidate H2: no materialization exists in static bytes, so R319 conclusion stands and the setter is unreferenced as a code address.

Discriminating observation: one single command must produce exact operand-token census for the little-endian dwords 7cf768 and 7cf762 across .text, .rdata and .data, with VA, raw offset, containing section and instruction row for each hit; all raw E8 and E9 rel32 scan hits targeting either address; all indirect call and jump sites (ff /2 and ff /4) within 64KB of any token hit or any 0x87c584 token hit, with 12 preceding and 4 following decoded rows; and any dword slot equal to either address followed by code that loads that slot.

Target: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe x86 PE, ImageBase 0x400000, .text VA 0x401000 raw 0x1000 virtual 0x3df38d raw size 0x3e0000. Use pefile for sections and imports.

Use capstone disasm_lite for any scan wider than 64KB. Only open detail=True on a handful of hit windows. Never call md.disasm() on the whole .text with detail=True. All scripts in /home/t628/projects/ra2-campaign-forge/_r320/cardA/ and must carry positive and negative controls. All numbers must be measured, never estimated.

Deliverables in _r320/cardA/: evidence.py, evidence.json, AUDIT.md, run_output.txt. One command from evidence.py must output every anchor, hash, token row, xref, instruction row and control result. Report the exact invocation and complete output. No backticks in card or report.

Positive controls: known E8 at 0x7cfbdf to 0x7cfe1c, known token A1 a184c58700c3 at 0x7cf762, known setter store token a384c58700 at 0x7cf778. Negative controls: fake address tokens 0x7cf769 and 0x7cf767, fake global 0x87c585, and a deliberately wrong E8 target 0x7cfe1d.
