# R291L Card B (hy4flash-free, exec, task 1152, 80 rounds)

Round: R291L. Work dir: /home/t628/projects/ra2-campaign-forge.
Goal: independently determine whether the Megawealth constructor 0x5c93e0 has any static caller and whether its object size or allocation site can be recovered from static bytes.

Question: is 0x5c93e0 called directly by any other function in the PE, and does any E8/E9 rel32, operand-text reference, or vtable slot point to it? If not, can a caller object type or new-size be established from static data?

Discriminating observation: four independent channels. Channel 1: operand text in insn.tsv containing 0x5c93e0. Channel 2: raw PE byte scan of every E8/E9 opcode across all sections, decoding signed rel32 to image-base-relative target and counting hits equal to 0x5c93e0. Channel 3: all dwords in the PE file equal to 0x5c93e0 (little endian) with file offsets and containing section. Channel 4: all vfunc entries across 988 classes in symbols.json equal to 0x5c93e0. Also scan for the 5-byte little-endian dword c0935c00 embedded at any alignment in call-like contexts. If all four channels are zero, H1 (no static direct caller recoverable) holds; if any nonzero, list each hit with address and section and reassess. Separately, dump the 0x5c93e0 function body from insn.tsv to its ret 0x18 at 0x5c9411 and report whether any immediate constant in the body equals a plausible allocation size, and whether the call to 0x5d5b60 is the only call.

Data sources: ra2bench/gamemd.exe (sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476), _r281_lead/insn.tsv, out/reverse/symbols.json. IMAGE_BASE=0x400000.

Deliverable script: _r291/r291l/cardB.py. One command, outputs _r291/r291l/cardB.txt. Must print: PE sha256; PE section table; four-channel counts with each nonzero hit listed; constructor body instruction list from 0x5c93e0 through 0x5c9411 with bytes and mnemonics; count of call instructions in body; list of immediate constants in body; wrong-offset controls for 0x5c93e1 and 0x5c93df across the same four channels; comparison control showing 0x5c9440 does appear as a vfunc slot (Megawealth slot0) so the channel methodology is sensitive. Self-test block at end prints TEST n PASS/FAIL for at least 12 assertions and final SUMMARY. All output ASCII, no backticks, no CR bytes.

Discipline: one-shot command only. No capstone full-detail disassembly. Do not infer runtime values or object types beyond static evidence; if H1 holds, state that caller object type and new size are not statically recoverable and must be resolved by win-main dynamic tracing. Do not modify files other than cardB.py and cardB.txt. Report task number 1152 and actual rounds used in the last line.
