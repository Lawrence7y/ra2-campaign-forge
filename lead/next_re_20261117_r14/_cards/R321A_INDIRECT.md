# R321 Card A: Threshold accessor indirect dispatch census

Task ID: R321A
Role: static-executor
Requested rounds: 80 (deliver as soon as reproducible evidence is obtained)

Question: setters 0x7cf768 and getter 0x7cf762 for the arena bound 0x87c584 have zero direct E8 and E9 references and zero materialized absolute addresses. Candidate H1: the accessors are reached by an indirect call or jump that loads a code slot through a table of addresses stored as module-relative offsets, so no absolute dword matches. Candidate H2: no code path reaches these accessors statically; they are dead or invoked only through external runtime patching.

Discriminating observation: one command must output all of the following from raw bytes, so H1 and H2 can be separated. First, complete disassembly of both accessor bodies through ret with byte sequences. Second, a census across .text, .rdata and .data of every little-endian dword whose value lies in the range from 0x401000 to 0x7e0000, with the raw address and section, then for each such slot report whether its value equals the absolute address of either accessor, equals the accessor VA minus ImageBase 0x400000, or equals the accessor VA minus any base in 0x400000, 0x10000000, 0x7c0000. Third, every indirect call and jump site in .text using capstone disasm_lite whose operand is a memory dereference such as dword ptr reg or dword ptr reg+disp, and for each such site within 0x200 bytes before it report any instruction that loads a dword from a static address whose value falls into the previous offset census. Fourth, all raw E8, E9, FF /2 and FF /4 sites whose resolved or operand target equals either accessor or whose 4-byte operand equals either accessor minus ImageBase. Fifth, positive and negative controls.

Target: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe x86 PE, ImageBase 0x400000, .text VA 0x401000 raw 0x1000 virtual size 0x3df38d raw size 0x3e0000. Use pefile for sections and capstone CS_MODE_32.

Use capstone disasm_lite for any scan wider than 64KB. Only open detail=True on a handful of hit windows to verify operand semantics. Never call md.disasm() on the whole .text with detail=True. All scripts in /home/t628/projects/ra2-campaign-forge/_r321/cardA/ and must carry positive and negative controls. All numbers must be measured, never estimated.

Deliverables in _r321/cardA/: evidence.py, evidence.json, AUDIT.md, run_output.txt. One command from evidence.py must output every anchor, hash, token row, xref, instruction row and control result. Report the exact invocation and complete output. No backticks in card or report.

Positive controls: known E8 at 0x7c9484 targeting 0x7cfb13, known token bytes a184c58700c3 at 0x7cf762, known accessor VA 0x7cf768. Negative controls: fake target 0x7cf769, fake offset value 0x3cf769, fake global 0x87c585.
