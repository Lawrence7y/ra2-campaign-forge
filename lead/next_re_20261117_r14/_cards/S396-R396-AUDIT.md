# S396 R396 Audit - Cross-check upstream arguments and critical-section helper chain

You are a read-only cross-family audit executor on t628. Requested budget: 65 turns. Do not launch gamemd.exe. Do not use whole-text detail=True disassembly. Do not edit anything outside _r396/audit. Verify or refute two executor cards with independent bounded Python passes against ra2bench/gamemd.exe, then write _r396/audit/result.json, evidence.txt and SUMMARY_AUDIT.md with the actual harness turn count.

Card A question: at the three direct callers of thunk 0x7d06e8 (0x7c9461, 0x7d1063, 0x7d33df), what static argument is set up, and does wrapper 0x7c9442 forward it. Card B question: are setter 0x7d06be calls to 0x7cd9f5 and 0x7cda56 bracket around the [0xb782c8] write, and does 0x7cda56 index 0x87c2a8 through import 0x7e11e8.

Lead precheck facts to check, not accept: SHA256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; ImageBase 0x400000; .text VA 0x401000 raw 0x1000 rsize 0x3e0000; .data VA 0x812000 raw 0x412000 rsize 0x6c000; thunk bytes a1 c8 82 b7 00 85 c0 74 0f ff 74 24 04 ff d0; setter bytes 56 6a 09 e8 2f d3 ff ff 8b 44 24 0c 8b 35 c8 82 b7 00 6a 09 a3 c8 82 b7 00 e8 7a d3 ff ff 59 8b c6 59 5e c3; wrapper 0x7c9442 bytes 837c2404e0; direct calls e882720000, e880f6ffff, e804d3ffff at 0x7c9461, 0x7d1063, 0x7d33df; helper 0x7cda56 bytes 55 8b ec 8b 45 08 ff 34 85 a8 c2 87 00 ff 15 ec 11 7e 00 5d c3. If any executor reports different numbers, recompute and explain the counting basis without declaring a fabricated winner.

Checklist, each item CONFIRMED, REFUTED or QUALIFIED with exact addresses and bytes:
A1 independently compute file hash and section mapping.
A2 independently dump and detail-decode bounded windows at 0x7d06e8, 0x7c9430, 0x7c9442 and the three caller addresses; list exact stack-argument instructions before each call.
A3 independently verify that the three E8 displacements resolve to 0x7d06e8 and that 0x7c9442 starts with cmp, not a call.
A4 independently state whether the argument setup is identical across all three callers, giving the exact push or mov instruction at each.
B1 independently recompute the two E8 targets in setter 0x7d06be and confirm the a3 write position.
B2 independently decode helpers 0x7cd9f5 and 0x7cda56 and verify the indexed table displacement a8 c2 87 00.
B3 independently parse the pefile import directory and report the exact name at IAT 0x7e11e8, if any.
B4 independently run a 64KB-chunk disasm_lite scan of .text and count operands containing 0x87c2a8; report the exact count and first 20 addresses. Never use whole-text detail=True.
Include negative controls for 0xdeadbeef and a fabricated symbol. Do not fabricate runtime facts. Write all artifacts only under _r396/audit. Deliver a concise audit table with one distinguishing sentence per main verdict and the actual turn count.
