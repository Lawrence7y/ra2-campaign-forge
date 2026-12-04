# R317 Continuation Audit: C1 and C2 Result

Task: R317C-AUD
Role: auditor
Family: hy4
Target: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe

## Verdict

FINAL CONTROLS: PASS
FINAL C1: PASS
FINAL C2: PASS
OVERALL: PASS

One invocation of verify.py produced 69 PASS lines and 0 FAIL lines. RESULT.txt is written by verify.py and contains the complete machine-generated check list.

## Method

All claims were recomputed from raw file bytes. The script uses pefile with fast_load=False for the PE and import tables. Wide .text scanning uses Capstone disasm_lite with detail=False. Only the small target bodies are disassembled with detail=True. No whole-.text md.disasm with detail=True is used.

Direct E8 callers were checked twice: once as a raw byte scan for opcode E8 plus rel32 target arithmetic, and once from decoded disasm_lite call operands. Raw little-endian dword hits and decoded operand-token hits were reported separately, including fake-negative controls.

## C1 Confirmations

Helper at 0x7cfe1c:
- 53 instructions, 177 bytes, ends with ret c3 at 0x7cfecc.
- IAT operand tokens and raw dwords each have exactly one hit for HeapReAlloc at 0x7e12a4, HeapAlloc at 0x7e1278, VirtualAlloc at 0x7e1294, and HeapFree at 0x7e127c.
- Heap handle 0xb78b9c appears 3 times by both operand-token and raw-dword conventions, at 0x7cfe3e, 0x7cfe6f, and 0x7cfea3.
- Size global 0x87c584 appears 0 times by both conventions.
- Exactly one raw E8 caller and one decoded E8 caller: 0x7cfbdf.

Initializer at 0x7cfecd:
- 85 instructions, 251 bytes, ends with ret c3 at 0x7cffc7.
- Only VirtualAlloc at 0x7e1294 appears in the body, once by both conventions, at 0x7cff1e.
- HeapAlloc, HeapFree, HeapReAlloc, heap handle 0xb78b9c, and size global 0x87c584 are all absent.
- Exactly one raw E8 caller and one decoded E8 caller: 0x7cfbee.

Both caller sites are inside the 0x7cfb13 body, which was independently bounded at 275 instructions and 777 bytes ending with ret c3 at 0x7cfe1b.

## C2 Confirmations

Setter at 0x7d06be:
- 13 instructions, 36 bytes, ends with ret c3 at 0x7d06e1.
- Zero raw E8 callers and zero decoded E8 callers.
- Zero operand-token xrefs anywhere in .text.
- No lea or register materialization of the setter address, either anywhere in .text or in the 8-instruction windows before calls.
- The body loads the caller-provided stack argument with mov eax, dword ptr [esp + 0xc] at 0x7d06c6 and stores eax to dword ptr [0xb782c8] at 0x7d06d2.
- Slot 0xb782c8 appears twice by both operand-token and raw-dword conventions, at 0x7d06ca and 0x7d06d2.
- Thunk address 0x7d06e8 appears zero times by both token and raw-dword conventions inside the setter body.

Thunk at 0x7d06e8:
- 11 instructions, 24 bytes, ends with ret c3 at 0x7d06ff.
- Exactly three raw E8 callers and three decoded E8 callers: 0x7c9461, 0x7d1063, 0x7d33df.
- Exactly three operand-token xrefs, all the call operands at those same addresses.
- Zero lea or register materializations of the thunk address anywhere in .text, and zero such materializations in the 8-instruction windows before calls.

## Controls

- File SHA-256 matches 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
- pefile fast_load=False resolves:
  - 0x7e1278 as KERNEL32.dll HeapAlloc
  - 0x7e127c as KERNEL32.dll HeapFree
  - 0x7e12a4 as KERNEL32.dll HeapReAlloc
  - 0x7e1294 as KERNEL32.dll VirtualAlloc
- ImageBase is 0x400000.
- .text mapped VA is 0x401000, raw pointer 0x1000, virtual size 0x3df38d.
- Fake negatives 0x87c585, 0x7e1279, 0xb78b9d, 0x7d06bf, 0xb782c9, and 0x7d06e9 all have zero token hits and zero raw-dword hits in the relevant bodies.
- Wide scan completed with 1392527 disasm_lite rows at detail=False.
- Whole .text raw dword count for setter address 0x7d06be is zero; for thunk address 0x7d06e8 is zero. This is consistent with the operand-token result: the thunk references are relative call operands, not stored absolute dwords.

## Discrepancies and Conventions

No discrepancy was found against the scheduling card.

The raw-byte and operand-token conventions agree on all checked bodies. For call-target xrefs, the raw E8 scan and decoded call operands agree exactly. For whole-.text materialization checks, absolute dwords for 0x7d06be and 0x7d06e8 are zero, while operand-token xrefs for the thunk are exactly the three direct call operands; that difference is expected because relative E8 encodings do not embed the absolute target as a dword.

The materialization check deliberately requires both a lea/mov/movzx/movsx mnemonic and an operand token for the specific target address. A generic register copy such as mov edi, eax is not counted unless the preceding instruction actually materializes the setter or thunk address. This avoids false positives from unrelated register moves near thunk call sites.

## Artifacts

- /home/t628/projects/ra2-campaign-forge/_r317/auditC/verify.py
- /home/t628/projects/ra2-campaign-forge/_r317/auditC/RESULT.txt
- /home/t628/projects/ra2-campaign-forge/_r317/auditC/AUDIT.md
