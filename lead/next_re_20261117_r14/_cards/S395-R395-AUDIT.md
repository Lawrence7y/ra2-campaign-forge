# S395 R395 Audit - Cross-check callback slot census and caller paths

You are a read-only cross-family audit executor on t628. Requested budget: 65 turns. Do not launch gamemd.exe. Do not use whole-text detail=True disassembly. Do not edit anything outside _r395/audit. Verify or refute the two executor cards with independent bounded Python passes against ra2bench/gamemd.exe, then write _r395/audit/result.json, evidence.txt and SUMMARY_AUDIT.md with the actual harness turn count.

Card A question: is there any decoded static WRITE to dword [0xb782c8] and what is the file-image value of the slot. Card B question: which direct callers reach 0x7d06e8 and whether adjacent slots 0xb782c0, 0xb782c4, 0xb782cc show a table-like initialisation pattern.

Card A precheck caveat: the slot VA 0xb782c8 maps to file offset 0x7782c8, beyond .data SizeOfRawData 0x6c000, so its file image is zero-fill/BSS and a raw dump is empty. The lead session found a candidate setter at 0x7d06be with bytes 56 6a 09 e8 2f d3 ff ff 8b 44 24 0c 8b 35 c8 82 b7 00 6a 09 a3 c8 82 b7 00 e8 7a d3 ff ff 59 8b c6 59 5e c3, decoding to a critical-section protected write of [0xb782c8] from [esp+0xc] and returning the old slot value in eax. Verify independently and do not accept from narrative.

Lead precheck facts to check, not accept: SHA256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000, .text VA 0x401000 raw 0x1000 rsize 0x3e0000, .data VA 0x812000 raw 0x412000 rsize 0x6c000, raw dword 0xb782c8 hits at offsets 0x3d06cc, 0x3d06d3, 0x3d06e3, 0x3d06e9, lite scan 1,151,117 instructions with zero operand-string hits for 0xb782c8, and 0x7d06e8 bytes a1 c8 82 b7 00 85 c0 74 0f ff 74 24 04 ff d0. If an executor reports different numbers, recompute and explain the counting basis without declaring a fabricated winner.

Checklist, each item CONFIRMED, REFUTED or QUALIFIED with exact addresses and bytes:
A1 independently compute the file SHA256 and section mapping.
A2 independently count raw dword occurrences of 0xb782c8 and list offsets.
A3 independently run a 64KB-chunk disasm_lite scan of .text and report instruction count and any operand hits for 0xb782c8.
A4 open detail=True only on narrow windows covering the raw hits and decode whether each reference is READ or WRITE; state explicitly if no WRITE exists.
A5 dump the 16-byte .data image at 0xb782c8 and state whether the slot is zero or nonzero, and whether it is a plausible VA under ImageBase.
B1 independently recompute direct E8/E9 callers of 0x7d06e8 in the .text lite scan and list all instruction addresses.
B2 independently decode bounded windows at each caller, including 0x7c9442, and verify whether the first stack argument is forwarded.
B3 independently count raw dwords for adjacent slots 0xb782c0, 0xb782c4, 0xb782cc and classify code hits by narrow detail decode.
B4 independently dump the 32-byte .data image at 0xb782b8 and check whether adjacent slots are zero or pointer-like.
A6 independently verify the setter window at 0x7d06be from real bytes, including the write at 0x7d06d2 and the return at 0x7d06e1; state whether a static WRITE exists. B5 independently search out/reverse/symbols.json for b782c8 and 7d06e8 and report exact counts.

Use pefile for section mapping with ImageBase subtraction, capstone detail=True only on narrow windows and hit instructions, and disasm_lite for broad scans. Include negative controls for 0xdeadbeef and a fabricated symbol. Do not fabricate runtime facts. Write all artifacts only under _r395/audit. Deliver a concise audit table with one distinguishing sentence per main verdict and the actual turn count.
