# R319 Card B: Sub-arena free-list layout and strides

Task ID: R319B
Role: static-executor
Requested rounds: 80 (deliver as soon as reproducible evidence is obtained)

Question: In the sub-arena initializer at 0x7cfecd, does the range 0x7cff0e through 0x7cff34 establish a row layout with a 0x1000 stride and a 0x7000 terminal bound, and are the chained list writes at 0x7cff3a through 0x7cff72 consistent with that stride? Candidate H1: yes, the body reserves at least 0x7000 bytes and links rows every 0x1000 bytes. Candidate H2: no, the 0x7000 bound is an unrelated threshold and the chain writes use a different effective stride.

Discriminating observation: exact instruction bytes, immediate values, computed addresses and branch conditions from 0x7cfeea through 0x7cff72, plus pefile-resolved import for the IAT call at 0x7e1294. Independent check: calculate the actual loop addresses from the register operations and compare to the observed stores at eax, eax-8, eax+0xfec, and eax+0xfe8.

Target: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe x86 PE. ImageBase 0x400000; .text VA 0x401000 raw 0x1000 virtual 0x3df38d.

Use capstone detail=True only on this approximately 200-byte window. For any wider scan use disasm_lite or raw bytes. All scripts in /home/t628/projects/ra2-campaign-forge/_r319/cardB/ and must carry positive and negative controls. All numbers must be measured, never estimated.

Deliverables in _r319/cardB/: evidence.py, evidence.json, AUDIT.md. One command from evidence.py must output every anchor, hash, instruction row, import resolution and control result. Report the exact invocation and complete output. No backticks in card or report.

Report:
- SHA256 and PE anchors;
- full disassembly from 0x7cfeea to 0x7cff75 with exact bytes;
- computed initial eax, edx and edi values symbolically from ebp+8, ecx+0xc and ebx;
- exact loop start, increment, terminal comparison and number of iterations encoded by the branch structure;
- exact store offsets relative to a row base and the effective distance between consecutive row bases;
- pefile-resolved DLL and function for IAT 0x7e1294, with argument push rows;
- positive controls: VirtualAlloc import resolution and known row-store bytes; negative controls: fake immediate 0x7010 and fake store offset 0xff1.
