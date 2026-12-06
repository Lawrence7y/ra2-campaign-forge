# R484 Card A · 8 tables slot-level disassembly and inbound evidence (80 rounds)
Goal: For R483 S1 candidate function-pointer table bases VA 0x7e8b38 and 0x7e8b1c (plus 0x7e8b14,0x7e8b0c as controls), decode every slot target and decide whether each base is a compiler-style per-class vtable or a hand-written callback array.
Environment: t628 Linux static-only. EXE /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe (image_base 0x400000). Use pefile, python3-capstone. Never start gamemd.exe.
Memory hard limit: never md.disasm() over the whole .text with detail=True. Use md.disasm_lite() on bounded chunks (<=64KB), and open detail=True only for the few hit addresses.
Deliverable: write /home/t628/projects/ra2-campaign-forge/_r484/cardA/forensic.py, evidence.json, summary.md. One consolidated Python run must emit all evidence plus positive and negative controls; do not split into many one-off shell probes. The script must be rerunnable and self-checking.
Required evidence:
1. For each of the four bases, read contiguous dwords until the run leaves .text or a 4-dword zero gap; output VA, file offset, 16-byte hex, slot index, slot VA, target section, first 12 decoded instructions of each target (detail=True only on targets), and classify simple prologues (push ebp/mov ebp,esp / push ebx / ret-like).
2. Scan .text linearly with disasm_lite in <=64KB chunks for E8/E9 direct references to each slot target and to each table base; count and list up to 10 addresses. Also scan for lea reg,[table_base] and mov immediate table_base; count and list up to 10. Separately test whether the table bytes appear referenced from .rdata/.data as raw dwords.
3. For 0x7e8b38 (25 slots) and 0x7e8b1c (6 slots), test contiguity: do slots form one aligned run, and does the adjacent dword before/after each run point into .text? Report exact boundary bytes.
4. Controls: positive control = any known IAT entry pointed into .text or known API thunk; negative control = 8 random .rdata addresses filtered by strict COL/TypeDescriptor absence. Must report both counts.
5. State a final classification per base with the discriminating observation. If evidence cannot distinguish compiler vtable from hand-written callback array, say so explicitly and list the missing evidence.
Do not touch any file outside _r484/cardA. No backticks in summary.md. No guessing: all numbers measured.
