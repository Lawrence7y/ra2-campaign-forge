# R317 Audit: Independently reproduce both static executor claims

Task ID: R317-AUD
Role: auditor

Target: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe

You must NOT trust or reuse the executor scripts or their evidence.json. Write your own independent checker at /home/t628/projects/ra2-campaign-forge/_r317/audit/verify.py from raw file bytes and your own capstone decoding. Use disasm_lite for wide scans; only open detail for a handful of hit addresses. Never do whole-text detail disassembly.

Check every claim below and give a single PASS/FAIL verdict per item, with the exact measured number or byte string:
1. PE section anchors for .text and .idata: VirtualAddress, PointerToRawData, VirtualSize, SizeOfRawData, and the RVA-to-file mapping.
2. At 0x7cfb13: exact prologue bytes; linear disasm_lite sweep bounds; the first ret and its address; total instruction count and byte length of the body as claimed (275 instructions, 777 bytes, ret c3 at 0x7cfe1b).
3. Token census inside 0x7cfb13..0x7cfe1b for exact dwords 0x87c584, 0xb78b9c, 0x7e1278, 0x7c946e, 0x7cd9f5, 0x7cda56: all must be zero. Fake tokens must be zero.
4. Direct call xrefs to 0x7cfb13 across .text: claimed 3 at 0x7c9484, 0x7d0fb6, 0x7d33ab. Count and addresses.
5. Calls from 0x7cfb13 body to 0x7cfe1c and 0x7cfecd: count and exact instruction bytes.
6. Caller A at 0x7d0f45..0x7d107c: prologue bytes, ret c3 at 0x7d107c, instruction count; call to 0x7d06e8 with bytes e880f6ffff at 0x7d1063; preceded by push esi and gate cmp dword ptr [0xb782c4], 0.
7. Caller B at 0x7d3374..0x7d33fc: prologue bytes, ret c3 at 0x7d33fc, instruction count; call to 0x7d06e8 with bytes e804d3ffff at 0x7d33df; preceded by push esi and gate cmp dword ptr [0xb782c4], 0.
8. Both callers have zero references to 0x7d06be and 0xb782c8; false if any exact token appears.
9. Sole write to 0xb782c8 across .text is a3c882b700 at 0x7d06d2; count all exact-token occurrences and identify which are writes.
10. Direct call xrefs across .text: 3 to 0x7d06e8 at 0x7c9461/0x7d1063/0x7d33df; 0 to 0x7d06be.
11. Positive controls: known bytes at 0x7c946e and 0x7d06e8 decode as expected; negative controls: aligned fake tokens yield zero.

One-command discipline: verify.py must do all 11 checks in a single invocation and write /home/t628/projects/ra2-campaign-forge/_r317/audit/VERIFY.json plus print all results. Finish with the command and its complete output. No backticks.
