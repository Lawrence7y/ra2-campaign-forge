R293CI Card A: saved EDX vtable slot1 identity and call site dispatch

WORKDIR /home/t628/projects/ra2-campaign-forge. Read-only static forensics; never start gamemd.exe or any GUI. Do not modify invariant files. Request 80 turns. Deliver one complete recomputable result, not incremental probing.

QUESTION Q1: At 0x5d79d0 in function 0x5d7590..0x5d7cc8, the chain is 0x5d759a mov [esp+0x6c],edx (entry EDX, normalized slot -176) -> 0x5d79b5 mov ecx,[esp+0x78] (same normalized slot) -> 0x5d79be mov edx,[ecx] -> 0x5d79d0 call [edx+4]. Determine whether the bytes and control flow around the call can statically select one of the six Initializer subclass vtables from _r293/r293cf/cardA/summary.json: 0x7eeebc, 0x7eeeb0, 0x7eeea4, 0x7eee98, 0x7eee8c, 0x7eee80. Distinguish two hypotheses: H1 = at least one static vptr write of those six values dominates the path to 0x5d79d0 within the same function; H2 = no such write exists in the function, so the slot 1 target is run-time selected and cannot be fixed statically.

METHOD: use one Python3 script writing one report file _r293/r293ci/cardA/EVIDENCE_R293CI_A.md and one machine-readable summary.json. Use pefile for section/offset mapping and capstone disasm_lite for linear scanning; use detail=True only on small windows around hits. Obey the anti-OOM red line: never md.disasm() on the whole 4 MB .text with detail=True.

CHECKS (print all in one invocation with positive and negative controls):
A1: read raw bytes at 0x5d759a, 0x5d79b5, 0x5d79be, 0x5d79d0 with image base 0x400000; report opcodes and disassembly; confirm 8954246c, 8b4c2478, 8b11, ff5204.
A2: enumerate every instruction in 0x5d7590..0x5d7cc8 that writes an immediate dword equal to any of the six vptr constants (encodings c7 with imm32), including address, raw bytes, mnemonic, operands, displacement, and enclosing basic block. Also enumerate writes of these values via mov reg,imm32 followed by a store if present.
A3: enumerate all direct E8 call instructions whose target is a known vptr-installing function 0x5d7d3c..0x5d7e4a, and report whether 0x5d7590 has any such call.
A4: for the six vtables from _r293/r293cf/cardA/summary.json, read slot 1 dword at vtable_va+4 directly from PE bytes and map to symbols.json vfuncs; report class name, slot 1 VA, and whether slot 1 VA has a direct E8 call edge anywhere in .text (use disasm_lite scan).
A5: positive control: the known vptr stores 0x5d7d45 and 0x5d7582 must be detected by the A2 scanner; report their values and bytes.
A6: negative control: vptr constants 0x7eee78 and 0x7fffffff must yield zero writes in the function window.
A7: verdict H1 or H2 with explicit statement of what evidence distinguishes them; if H2, state exactly which runtime information is missing and cannot be recovered statically.

Also print sha256 of gamemd.exe and out/reverse/symbols.json. Keep all numbers measured. Finish with a JSON block with keys Q1, verdict, writes, slot1, controls_pass, sha256.
