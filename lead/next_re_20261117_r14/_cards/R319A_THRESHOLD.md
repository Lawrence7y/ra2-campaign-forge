# R319 Card A: Arena threshold setter and size global

Task ID: R319A
Role: static-executor
Requested rounds: 80 (deliver as soon as reproducible evidence is obtained)

Question: Which code path sets the arena bound in global 0x87c584? Candidate H1: the tiny getter at 0x7cf762 and setter at 0x7cf768 are the only accessors, and the setter is reached only indirectly through a function pointer or table, not a direct E8 call. Candidate H2: there is a direct E8 caller or another body that writes 0x87c584.

Discriminating observation: exact byte encoding and instruction rows for 0x7cf762, 0x7cf768, 0x7cf776, 0x7cf778; all raw dword token hits for 0x87c584 in .text and which hits are loads versus stores; all E8/E9 rel32 references targeting 0x7cf762 or 0x7cf768; all dword immediates in .rdata/.data that equal either address and any code that loads them. Look specifically at the three other token hits at 0x7c9475, 0x7d0f9c, and 0x7d339d, and identify their containing function bodies and whether they are reads or writes.

Target: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe x86 PE. ImageBase 0x400000; .text VA 0x401000 raw 0x1000 virtual 0x3df38d; .rdata and .data resolved through pefile.

Use capstone disasm_lite for any scan wider than 64KB, but note that linear lite decoding may desynchronize in packed or data-interleaved regions. For xrefs, ALSO scan raw bytes for E8/E9 rel32 patterns and for exact dword immediates, and require agreement before concluding zero direct callers. Never call md.disasm() on the whole .text with detail=True. Open detail only for a handful of hit windows. All scripts in /home/t628/projects/ra2-campaign-forge/_r319/cardA/ and must carry positive and negative controls. All numbers must be measured, never estimated.

Deliverables in _r319/cardA/: evidence.py, evidence.json, AUDIT.md. One command from evidence.py must output every anchor, hash, token row, call edge, instruction row and control result. Report the exact invocation and complete output. No backticks in card or report.

Report:
- SHA256 and PE anchors;
- exact bytes and disassembly for all four getter and setter bodies;
- every exact 0x87c584 dword token hit with enclosing function or nearest preceding ret and whether the instruction reads or writes it;
- raw E8/E9 rel32 call and jump xrefs to 0x7cf762 and 0x7cf768, and to each of the three other token-hit addresses' containing functions if identifiable;
- any dword slots in .rdata/.data equal to 0x7cf762 or 0x7cf768 and code references to those slots;
- positive controls: known E8 at 0x7cfbdf to 0x7cfe1c and known token at 0x7cf763; negative controls: fake tokens 0x87c585 and 0x7cf769 and a deliberately wrong E8 target.
