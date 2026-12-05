TASK R323-B: IDENTIFY OWNERS OF 0x7d4975 / 0x7d58f0 CALLER BODIES
Repo: /home/t628/projects/ra2-campaign-forge. Binary: ra2bench/gamemd.exe. Prior R322 facts: globals 0x87cb98=3, 0x87cb9c=7, 0x87cba0=120, 0x87cba4=10; helper 0x7d4b92 and 0x7d5a2e compare key [edx+4] and key [edx] with constants 2 and 1. Three helpers at 0x7d482c, 0x7d4975, 0x7d58f0 do not all load 0x87cba0/0x87cba4; they read other globals and token counts 4/4/2/3.
Question: which named class or routine owns the caller bodies at 0x7d4975 and 0x7d58f0, and which global holds the owner object or table pointer? Distinguish candidates by (a) bounded disassembly of each caller up to first ret with all global VA operands and target calls, (b) symbols.json closest named functions and any RTTI or vtable records near 0x7d4975/0x7d58f0 and the globals each reads, (c) cross references to globals 0x87cb98/0x87cb9c/0x87cba0/0x87cba4 including writes versus reads, (d) the key constants 2 and 1 and whether they are passed into the same table-walk helper or separate ones. Do not assume 0x87cba4 belongs to these two callers. Report positive and negative evidence.


DISPATCH RULES
- Request 80 turns. Use ONE batched bash command for all evidence. Do not split into one-fact-per-command probes.
- Use pefile/capstone disasm_lite for any full-section scan; never open md.detail=True over the whole 4MB text at once. Only targeted addresses may use detail=True.
- Output every number as measured, with the exact command output included. No estimates. Mark positive and negative controls.
- Do not launch gamemd.exe or do any dynamic work. Do not modify R14_COMMON, LEAD_LOCK, LEDGER, STATUS_BOARD, BOARD_ARCHIVE, or any CR invariant file. Do not write _cards.
- Report raw addresses, byte sequences, file offsets, xrefs, table slots and a compact conclusion. Distinguish proved from hypothesized.
