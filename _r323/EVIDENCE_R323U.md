# R323U evidence: upstream callers of parent-slot peers and store encoding

Question A: do decoded direct E8 callers of 0x665fe8 or 0x66607d add a further static split between the two parent-slot constructor peers? Verdict H3 under the card rule because there are zero such direct callers; ret bodies are boundable, so this is not a decoding failure.

Question B: between each constructor call and its following slot store, is ESI reassigned, and do the two store encodings differ only in displacement? Verdict H1: no ESI reassignment, identical opcode C7 and modrm 86, only disp32 differs, immediate 0x7e4dd8 common.

Lead rule-D recomputation: _r323/lead/ruleD_recompute_u.json, 35 of 35 checks PASS after fixing the local modrm byte index to byte 1. Exact quantities:
- insn.tsv rows 1392706; hashes match all three corpus files.
- decoded direct E8 calls to 0x665fe8: 0; to 0x66607d: 0; ret rows in 0x640000..0x680000: boundable, as reported by both executor A and auditor.
- strict parent ret body 0x665647..0x667a26: 53 direct E8 calls to 0x477be0, 2 decoded writes to 0x6cc or 0x734, 55 decoded writes of 0x7e4dd8.
- symbols mapping by integer vtable VA: 0x7e4dd8 maps to ?$TypeList@H; 0x7e4db8 maps to ?$VectorClass@H.
- row 0x665fe8 bytes e8f31be1ff call 0x477be0; row 0x665ff9 bytes c786cc060000d84d7e00 store to ESI+0x6cc; row 0x66607d bytes e85e1be1ff call 0x477be0; row 0x66608e bytes c78634070000d84d7e00 store to ESI+0x734.
- PE anchors at all four addresses decoded from RVA with ImageBase 0x400000 and .text RawPointer 0x1000; each anchor prefix matches the TSV row.
- fake addresses 0x665fe9 and 0x66607e absent; output files LF only, zero CR and zero backticks.

Free HY4 accounting: executor task 2012 requested 80 turns, reported 15 framework turns and 10 self-reported turns, 2.23 min, H3, no OVERTIME. Executor task 2013 requested 80 turns, reported 11 framework turns and 7 self-reported turns, 2.95 min, H1, no OVERTIME. Auditor task 2014 requested 80 turns, reported 11 framework turns and 8 self-reported command calls, 3.32 min, A H3 and B H1, no OVERTIME. Auditor numbers were not adopted directly; lead recomputation confirmed the zero caller counts, 53 calls, two slot writes, 55 vptr writes, store byte decomposition and PE anchors.

Controls: no gamemd.exe launch, no whole-text detail disassembly, no gate or FACT_INDEX edit, no dynamic inference. No orphan forensic process from this round.
