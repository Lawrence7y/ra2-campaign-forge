# R295 round6 card B: independent verification of shared operand and callee roles

Request 80 turns. Use a single script and one command to output all checks and self tests.

Question: does an independent method confirm that the saved-edx operand at 0x5d7590 feeds both 0x526d90 and 0x528c00, and that these two callees have distinguishable static roles.

Distinguishing observations: instruction-level def use of esi between the two pushes, exact E8 target decoding from raw bytes, callee ret widths and call graph summaries computed by a different approach than card A.

Environment: /home/t628/projects/ra2-campaign-forge. PE ra2bench/gamemd.exe, image base 0x400000, .text VA 0x401000 raw 0x1000. Large scans use disasm_lite or chunks no larger than 64 KB. Full-text detail disassembly is forbidden.

Tasks:
1. Independently compute E8 targets at 0x5d766b and 0x5d76a9 using only raw little endian rel32 arithmetic. Report bytes, rel32, target.
2. Decode the window 0x5d7655..0x5d76b2 with detail and produce a def-use table for esi. List every write to esi from 0x5d7655 through 0x5d76b2 inclusive, and every push esi with address.
3. Bound 0x526d90 and 0x528c00 by scanning forward for the first ret using disasm_lite. Recount instruction totals and all E8 direct call targets using a byte-anchored pass. Compare with card A numbers: 84 instructions and six E8 for 0x526d90, 146 instructions and eleven E8 for 0x528c00.
4. Report ret operand for each callee and infer the minimum number of stack arguments each was written to consume. State whether that inference is consistent with pushes at the caller.
5. Positive controls: raw rel32 arithmetic on known call 0x5d766b must yield 0x526d90; known prologue bytes 81ec14010000 at 0x5d7590. Negative controls: corrupt rel32 00000000 at 0x5d766b must not yield 0x526d90; fabricated function 0x59999999 must have no decoded instructions.
6. Write summary to _r295/round6/b/SUMMARY_B.md and raw output to _r295/round6/b/result.txt. End with DONE and no backticks in card prose.
