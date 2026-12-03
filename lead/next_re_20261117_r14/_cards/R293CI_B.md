R293CI Card B: global 0xabfda0 element type and slot semantics

WORKDIR /home/t628/projects/ra2-campaign-forge. Read-only static forensics; never start gamemd.exe or any GUI. Do not modify invariant files. Request 80 turns. Deliver one complete recomputable result, not incremental probing.

QUESTION Q2: In function 0x5d7590..0x5d7cc8, two indirect calls remain not connected to saved EDX: 0x5d7b16 ff5008 call [eax+8] and 0x5d7bcc ff5208 call [edx+8]. Prior evidence says their base registers derive from globals 0xabfda0 and 0xabfda8. Determine whether static bytes can identify what object type occupies these globals and what +8 slot means, to distinguish H1 = call-site vptr storage for a recoverable static object type with a named slot 8 target, from H2 = runtime-only container element value, no static type/slot binding.

METHOD: use one Python3 script writing one report file _r293/r293ci/cardB/EVIDENCE_R293CI_B.md and one machine-readable summary.json. Use pefile for section/offset mapping and capstone disasm_lite for linear scans; detail=True only in small windows. Never run md.disasm() with detail=True on the whole .text.

CHECKS (print all in one invocation with positive and negative controls):
B1: decode 0x5d7b16 and 0x5d7bcc with raw bytes and disassembly; show the last defining instructions for eax and edx in a small linear window preceding each call, with normalized ESP slots where stack-based.
B2: find all .text instructions that reference absolute address 0xabfda0 or 0xabfda8, either as mov reg,[imm32] (a1/a3 encodings or 8b with disp32 and no base) or lea, or c7 imm32 stores; list address, bytes, mnemonic, operands and enclosing function boundaries where recoverable.
B3: search out/reverse/symbols.json for any vtable_va or type_descriptor or class whose name or address is near 0xabfda0 or 0xabfda8; separately search all .rdata dwords for values 0xabfda0 and 0xabfda8 and report hits.
B4: enumerate any vptr imm32 writes within the same function 0x5d7590..0x5d7cc8 into the stack slot used by the base register at each call, and state whether any of those writes are among the six Initializer vtables 0x7eeebc/0x7eeeb0/0x7eeea4/0x7eee98/0x7eee8c/0x7eee80 or the base 0x7eee74.
B5: for the plus-8 slot, count how many vtable entries in symbols.json have slot at offset +8 and resolve to a .text VA; list the first 20 with class name, vtable_va, slot VA, and whether slot VA has a direct E8 call edge in .text. This tests whether static data alone narrows the slot semantics.
B6: positive control: ensure the scanner finds a known absolute global reference 0xa8b238 or 0x87f7e8 (whichever is present in .text) and the known indirect calls ff5008/ff5208 at the stated addresses.
B7: negative control: an impossible address 0xabfdfc must yield zero .text references and zero symbols.json matches.
B8: verdict H1 or H2 with explicit evidence; if H2, state which runtime information is missing.

Also print sha256 of gamemd.exe and out/reverse/symbols.json. Keep all numbers measured. Finish with a JSON block with keys Q2, verdict, global_refs, slot8, controls_pass, sha256.
