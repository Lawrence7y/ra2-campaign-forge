# R292 Audit - deepseek-v4.1-flash - audit - 50 turns

Read-only cross-family audit on t628. Do not start gamemd.exe. Do not inspect harness, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Do not use backticks anywhere. Do not modify any file except your single output /home/t628/projects/ra2-campaign-forge/_r292/r292p/audit/audit.txt. Use one Python command to emit all evidence and checks in a single pass. Request 50 turns; deliver in one shot.

Audit these claims from R292 lead session and two hy4flash-free executor cards. For each, mark CONFIRMED, PARTIAL, or REFUTED with a concrete address and byte or instruction counter-evidence.

Claim set:
1. gamemd.exe sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; insn.tsv has 1392706 rows strictly ascending by address.
2. 0x5d5c23 and 0x5d6826 each install CCINIClass vtable 0x7e1af4 into slot 0 of an object, NOT into +0x38. The +0x38 stores are 0x5d5c32 (mov [esi+0x38],edi) and 0x5d6839 (mov [edi+0x38],esi).
3. Constructor path 0x5d5b60..0x5d5d1d has 7 direct call/jmp callers: 0x5c0df3, 0x5c1494, 0x5c5d03, 0x5c6173, 0x5c9403, 0x5ca653, 0x5cb3c3. Lazy path 0x5d67b0..0x5d688d has 2: 0x668ba0, 0x679dc6. Verify both TSV operand text and raw PE E8 rel32.
4. Lazy path gates on cmp [edi+0x38],ebx at 0x5d67bd with ebx zeroed by xor ebx,ebx at 0x5d67b7; edi=ecx (this). Nonzero jumps to 0x5d6885; zero falls through to push esi, push 0x58, call 0x7c8e17 at 0x5d67c9, mov esi,eax, add esp,4.
5. CardA E5 generic pattern finds exactly 3 matches: 0x438ea3, 0x5d67bd, 0x5f1710; only 0x5d67bd pairs with size 0x58 and CCINIClass vtable 0x7e1af4. Other two use sizes 0x5c and 0x54.
6. 0x7c8e17 is a 6-instruction wrapper: push 1; push [esp+8]; call 0x7c9442; pop ecx; pop ecx; ret. Its bytes are 6a01ff742408e8200600005959c3. Nearest preceding ret is 0x7c8e16; next instruction 0x7c8e25 is a separate function with push ebp/mov ebp,esp.
7. 0x7c9442 is a heap allocator wrapper: cmp [esp+4],-0x20; ja 0x7c946b; push [esp+4]; call 0x7c946e; test eax,eax; pop ecx; jne 0x7c946d; cmp [esp+8],eax; je 0x7c946d; push [esp+4]; call 0x7d06e8; test eax,eax; pop ecx; jne 0x7c9449; xor eax,eax; ret.
8. Both call sites 0x5d5bf9 and 0x5d67c9 are cdecl caller-clean: callee ends with bare ret (no ret imm16), each caller executes add esp,4 after mov reg,eax. Static evidence cannot prove the pushed 0x58 is a byte count or a runtime allocation address; only that it is the immediate argument.
9. Exact call references to 0x7c8e17 in insn.tsv number 2832; exact operand 0x7c8e18 count 0; exact operand 0x7e1af5 count 0.
10. No store to [reg+0x39] inside either function interval 0x5d5b60..0x5d5d1d or 0x5d67b0..0x5d688d.

Inputs: _r281_lead/insn.tsv, out/reverse/symbols.json, ra2bench/gamemd.exe, _r292/r292p/cardA/cardA.txt, _r292/r292p/cardB/cardB.txt, _r292/r292p/lead_recalc.txt, _r292/r292p/lead_recalc2.txt, _r292/r292p/card_verify.txt. Output: only audit.txt with a concise verdict table and a SELF-CHECK section. All files LF only, zero CR, zero backticks.
