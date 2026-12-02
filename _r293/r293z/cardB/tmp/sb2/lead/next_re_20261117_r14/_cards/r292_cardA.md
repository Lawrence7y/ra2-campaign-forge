# R292 Card A - hy4flash-free - exec - 80 turns

Static-only task on t628. Do not start gamemd.exe. Do not inspect harness, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Do not use backticks anywhere in scripts or evidence. Write only under /home/t628/projects/ra2-campaign-forge/_r292/r292p/cardA. Use one Python command to emit all evidence, statistics, positive and negative controls, and self-checks in a single pass. Request 80 turns; deliver as soon as reproducible.

Question: In the MultiplayerGameMode code, the CCINIClass pointer at +0x38 is installed at 0x5d5c23 (constructor path 0x5d5b60..0x5d5d1d) and 0x5d6826 (lazy path 0x5d67b0..0x5d688d). Are there other static write sites to +0x38 within or near those two functions, and what are the immediate callers and the upstream condition that gates the null-check branch at 0x5d67bd?

Discriminating observations: every store instruction whose destination is [reg+0x38] within exact function byte intervals; exact-operand references to 0x5d5b60 and 0x5d67b0 as call or jmp targets in insn.tsv and as raw E8/E9 rel32 in PE bytes; for the lazy path, the instructions from function start up to the cmp at 0x5d67bd that set edi and evaluate [edi+0x38]; whether the same null-check pattern appears elsewhere.

Inputs: _r281_lead/insn.tsv, out/reverse/symbols.json, ra2bench/gamemd.exe. Output: cardA.py and cardA.txt.

Deliver all of the following in cardA.txt:

E1 PE SHA256 and insn.tsv row count. State insn.tsv sorted ascending by address. State PE ImageBase and section count.

E2 Exact function intervals: for each of 0x5d5b60 and 0x5d67b0, list nearest preceding ret and next ret from insn.tsv, instruction count inside, and all direct call/jmp references to that start address (count and addresses). Also give raw E8/E9 rel32 reference counts computed from PE bytes.

E3 For each interval, list every store whose destination operand is a memory expression with displacement 0x38 (for example mov [esi+0x38], reg or mov [edi+0x38], reg). For each store give address, raw bytes, mnemonic, operand, and the immediate preceding 6 instructions. State count and whether 0x5d5c23 and 0x5d6826 are the only such stores.

E4 Quote the exact instruction sequence from 0x5d67b0 through 0x5d67d0 with addresses, raw bytes, mnemonics, and operands. Identify the instruction that sets edi, the one that reads [edi+0x38], the branch instruction and its target, and the instructions that prepare the push 0x58 and call 0x7c8e17.

E5 Search the whole insn.tsv for the exact normalized pattern of a byte/dword comparison of [reg+0x38] against zero followed within 6 instructions by a call to 0x7c8e17 and a store to [same reg+0x38]. List all matches with addresses and state whether 0x5d67bd is unique.

E6 Positive controls: exact bytes at 0x5d5c23 (c707f41a7e00) and 0x5d6826 (c706f41a7e00) from both TSV and PE; exact class for vtable 0x7e1af4. Negative controls: off-by-one operand 0x7e1af5 count zero; a store to [reg+0x39] inside either interval count zero.

E7 Conclusion: state which +0x38 write sites are statically confirmed, which callers are statically identifiable, what upstream condition gates the lazy null check, and what remains statically undecidable. Do not infer runtime allocation addresses or source-level field names.

Add a SELF-CHECK section with at least 20 PASS or FAIL lines computed from the measured data. All files LF only, zero CR, zero backticks.
