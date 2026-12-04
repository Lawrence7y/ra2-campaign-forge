# R301 Card B - row table layout

Role: executor. Requested budget: 80 turns. Deliver reproducible static evidence only. Do not launch gamemd.exe. Do not use meta-audit topics.

Question: Can the 0xb78a80 row table structure be recovered from static bytes and decoded references, specifically a 0x480-byte row and a 9-dword subrecord semantics? If not, state exactly what remains runtime-only.

Required evidence in one batched command: use pefile for section mapping, capstone disasm_lite for any wide scan and detail=True only on specific hit addresses, and offline TSV/JSON cross references. Decode 0x7d3140-0x7d31d0 around the 0x7d3186 call, the 0xb78a80 references, and nearby loops that use stride 0x480 or 0x24. Extract allocation size, destination global, source buffers, dword offsets, repeat counts and any literals that distinguish a 0x480 row from other interpretations. Search decoded references for 0xb78a80, 0x480, 0x120, 0x9, 0x24 and the allocator called at 0x7d3186. Provide positive and negative controls and link each to a hypothesis. Report exact bytes, file offsets, section names, and script used. Final answer must be a concise lead-ready summary with file paths for all outputs. Write outputs under _r301b/.
