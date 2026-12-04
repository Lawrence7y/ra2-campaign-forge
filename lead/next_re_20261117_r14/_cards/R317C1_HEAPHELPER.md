# R317 Card C1: Cold pool helpers 0x7cfe1c and 0x7cfecd

Task ID: R317C1
Role: static-executor
Requested rounds: 80 (deliver as soon as reproducible evidence is obtained)

Question: Is 0x7cfe1c a HeapReAlloc or HeapAlloc cold-growth helper for the 0x87c584 arena, and what is 0x7cfecd? Discriminating observation: exact relocated HeapAlloc IAT 0x7e1278 or HeapReAlloc IAT 0x7e127c operand bytes inside each strict body, heap handle 0xb78b9c, size global 0x87c584, and each function's outbound call edges. An import-table resolution of the IAT target with KERNEL32 HeapAlloc versus HeapReAlloc versus neither is decisive.

Target: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe (x86 PE). ImageBase 0x400000, .text VA 0x401000 raw 0x1000, imports in .rdata.

Use capstone disasm_lite for any scan wider than 64KB. Never call md.disasm() on the whole .text with detail=True. Open detail only for a handful of hit addresses. All scripts go in /home/t628/projects/ra2-campaign-forge/_r317/cardC1/ and must carry both positive and negative self-controls. All numbers must be measured, never estimated.

Deliverables in _r317/cardC1/: evidence.py, evidence.json, AUDIT.md. One command from evidence.py must output every anchor, count, hash, token row, call edge and control result.

Specifically determine and report:
- strict extent, instruction count and byte length of each body up to its first ret, with exact first and last bytes;
- exact-token census inside each body for 0x87c584, 0xb78b9c, 0x7e1278, 0x7e127c, 0x7cfb13, 0x7c946e, and fake-token negatives 0x87c585, 0x7e1279, 0xb78b9d;
- every call instruction with exact bytes, resolved target, and for IAT calls the pefile-resolved DLL and function name;
- direct call xref count and addresses for each function across .text using disasm_lite;
- whether the body grows or reallocates the arena, versus being another self-contained allocator or an unrelated initializer;
- positive controls: a known HeapAlloc row from 0x7c946e and the known two helpers called from 0x7cfb13; negative controls: fake tokens and a deliberately wrong address.

Report the exact evidence.py invocation and complete output. No backticks in card or report.
