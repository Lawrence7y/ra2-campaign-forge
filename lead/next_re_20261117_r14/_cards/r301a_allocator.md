# R301 Card A - allocator call chain

Role: executor. Requested budget: 80 turns. Deliver reproducible static evidence only. Do not launch gamemd.exe. Do not use meta-audit topics.

Question: Are calls at 0x7cb365 and 0x7cb37e to 0x7d3374 on the path that creates the 20-entry object-address table published by the loop at 0x7cb390? Is 0x7d3374 the table allocator, an object allocator, or neither?

Required evidence in one batched command: use pefile for section mapping, capstone disasm_lite for any wide scan and detail=True only on specific hit addresses, and offline TSV/JSON cross references. At addresses 0x7cb300-0x7cb460 and 0x7d3374-0x7d3500 decode exact instructions with bytes. Identify arguments to both calls, return-value handling, writes to 0xb78bc4 or 0xb78a80, allocation size constants, and any call to the 0x7cb390 loop. Search existing decoded references for call targets and data xrefs to 0x7d3374, 0xb78bc4, 0xb78a80, 0x7cb365, 0x7cb37e and 0x7cb390. Provide at least one positive and one negative control and state which hypothesis each observation distinguishes. Report exact bytes, file offsets, section names, and commands or script used. Final answer must be a concise lead-ready summary with file paths for all outputs. Write outputs under _r301a/. No backticks on the card is required only for card text; evidence files should be plain UTF-8.
