# R293V Audit - deepseek - audit - 50 turns

Static-only readonly audit on t628. Never start gamemd.exe. Never inspect harness source, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. No backticks anywhere. Write only under /home/t628/projects/ra2-campaign-forge/_r293/r293v/audit. Use ONE Python command emitting all evidence, statistics, positive controls, negative controls and self-checks in one pass. Request 50 turns and deliver as soon as reproducible.

Audit target: two completed hy4flash-free execution cards in _r293/r293v/cardA and _r293/r293v/cardB. Do not trust their summaries. Recompute each numbered claim from raw PE and instruction TSV.

Claims to audit:
A1: [0xabed10] is an owning pointer to a rebuilt flat buffer; 0x585904 loads it, 0x585909 pushes it, 0x58590a calls 0x7c8b3d, 0x585912 nulls it. At least eight sites load [0xabed10] and pass it to 0x7c8b3d.
A2: [0x89c2dc] is a dimension; the 0xabed10 rebuild allocation size is dim*dim*0x50, while the separate 0x42ac70 path allocates dim*dim*4 via 0x7c8e17.
A3: Sibling rebuild loops contain calls to 0x58bdc0 and pointer increments of 0x50 near 0x578ea7/0x57a109/0x5856ff/0x585d53.
B1: The six E8 direct callers of 0x5f1960 are exactly 0x5f0227/0x5f1673/0x5f16b0/0x5f1bab/0x5f3673/0x5f36b0 with the bytes e834170000/e8e8020000/e8ab020000/e8b0fdffff/e8e8e2ffff/e8abe2ffff.
B2: Caller hosts install NullModemClass vptr 0x7eefdc and ConnManClass vptr 0x7ec1d4; no host installs ConvertClass or VectorClass vtables; host set is disjoint from the six R293F VectorClass-family hosts.
B3: No +0x38 writes exist in any of the six caller host functions. The NullModemClass constructor 0x5f15c0 has xor ecx,ecx at 0x5f15ca and mov [eax+0x38],ecx at 0x5f15fa, so +0x38 is zeroed, not seeded with a vtable.
B4: Function-boundary discrepancy: lead recalc using previous-ret+1 gives hosts 0x5f0170/0x5f1645/0x5f1b64/0x5f3645, while Card B gives 0x5f0185/0x5f1650/0x5f1b70/0x5f3650. Report the exact bytes/disassembly from previous ret through the first meaningful instruction for at least 0x5f1645 and 0x5f1650, state which convention each card used, and whether the discrepancy changes any class-overlap conclusion.

Data: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv columns address TAB bytes TAB mnemonic TAB operands, /home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json classes map, /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe. Do not disassemble whole .text with detail=True.

Output: audit.py, audit.txt, summary.json with PASS/FAIL per claim and explicit CONFIRMED/PARTIAL/REFUTED verdicts. Positive controls: raw bytes 892d10edab00, c70510edab0000000000, a3dcc28900, 0fafc0, 8d3c8500000000, c706dcef7e00, c706d4c17e00. Negative controls: one +0x38 write with register source, one +0x38 immediate write that is not a vtable, and one nearby add 0x50 that is not a global write.
