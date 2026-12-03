# R295 round6 card A: callee roles and operand stack provenance

Request 80 turns. Deliver one script that outputs all evidence and self tests in a single command.

Question: at 0x5d7590, are 0x526d90 and 0x528c00 characterizable from static code as INI enumeration and INI string retrieval, and is the saved-edx argument at 0x5d7655 passed to both calls with the same stack value.

Distinguishing observations: function bodies of the two callees, their direct call targets and imported thunks, their argument counts and return uses, plus byte-level reconstruction of the push sequence at 0x5d7655..0x5d76a9.

Environment: working directory /home/t628/projects/ra2-campaign-forge. PE ra2bench/gamemd.exe, image base 0x400000, .text VA 0x401000 / raw 0x1000. Use pefile plus capstone disasm_lite for linear scans, detail only on small target windows. Never full-text detail disassembly.

Tasks:
1. Decode 0x5d7655..0x5d76ae. Print every instruction address, bytes, mnemonic, op string. Identify the exact push sequence feeding each E8 call.
2. Disassemble complete function ranges containing 0x526d90 and 0x528c00. Bound each function by the nearest ret and by symbols.json if available. Print instruction counts, direct E8 targets, FF indirect calls, global string references, arg pushes and final return usage.
3. Scan .text with disasm_lite for direct E8 callers of 0x526d90 and 0x528c00. Print count and first 30 addresses for each. Do not run regex on raw bytes as the only evidence.
4. Verify at 0x5d7655 the saved-edx value comes from [esp+0x6c], which was written at function prologue, and is pushed as esi at both 0x5d7662 and 0x5d76a1 before the two calls. State whether a single shared operand value reaches both callees.
5. Positive controls: known helper 0x7b4630 bytes 53568b74240c8bd9 and known call 0x5d766b bytes e820f7f4ff. Negative controls: fabricated address 0x59999999 and byte pattern de ad be ef must yield zero callers or no decode match.
6. Output a compact table plus sha256 of PE file, script file, stdout body. Write summary to _r295/round6/a/SUMMARY_A.md and raw output to _r295/round6/a/result.txt.

Verdict must choose H1 same shared operand with static role evidence, H2 different operands or no role evidence, H3 cannot distinguish. Avoid runtime identity claims. End with DONE and keep card prose free of backticks.
