# R297AS static main attack close

Question A: is 0x7c970c, the sole outgoing target of generic helper 0x7c978a, a construction root or another generic runtime helper.

Verdict A H2 generic runtime helper family. The strict body of 0x7c970c is 37 decoded rows from 0x7c970c to the ret at 0x7c9789. It has five direct outgoing call edges to 0x7cbec1, 0x7d107d, 0x7d107d, 0x7d0f45 and 0x7cbeca, zero immediate stores of vtable literals 0x7e195c, 0x7edfac, 0x7f108c or 0x7e1964, zero writes involving offset 0x5518, and zero sub esp frame patterns. The corpus has exactly one decoded E8 in-edge into 0x7c970c, from 0x7c978e inside the strict body of 0x7c978a; the fake address 0x7c970d has zero exact E8 in-edges. PE bytes at 0x7c970c start 56e8af270000ff35, and bytes at 0x7c978a start ff742404e879ffff. symbols.json has no class record keyed to either helper address. The 0x7c978a to 0x7c970c edge is a private two-helper chain, not a route into object construction.

| item | value |
|---|---|
| strict body | 0x7c970c..0x7c9789, 37 decoded rows |
| outgoing direct calls | 5, to 0x7cbec1, 0x7d107d, 0x7d107d, 0x7d0f45, 0x7cbeca |
| vtable literal stores | 0 |
| offset 0x5518 writes | 0 |
| sub esp patterns | 0 |
| exact E8 in-edges | 1, from 0x7c978e |
| fake in-edges at 0x7c970d | 0 |
| verdict | H2 generic runtime helper family |

Question B: do the dereference reads at 0x429331 and 0x6933a4 access the MouseClass vptr cell at 0x87f7e8, and do the listed 0x67e870 callers show construction patterns.

Verdict B mixed but resolved on cell identity. Both reads are the exact instruction mov edx, dword ptr [0x87f7e8] with PE bytes 8b15e8f78700. At 0x429331 the code loads edx from that cell, pushes 0x87f7e8 as this and calls dword ptr [edx] at 0x42933e. At 0x6933a4 it loads the same cell into edx, pushes 0x87f7e8 as ecx and calls dword ptr [edx + 0x48] at 0x6933b1. The same dword cell is written at 0x40d1b2 with mov dword ptr [0x87f7e8], 0x7e1964, which symbols.json identifies as the MouseClass vtable_va. These are vptr-slot loads from the globally addressed MouseClass vptr cell, not a separate pointer container holding a different object. For the seven listed 0x67e870 caller starts 0x72ad20, 0x533fd0, 0x4a8960, 0x4c6320, 0x5349c0, 0x675210 and 0x67f9c0, every body has zero vtable literal stores and zero offset 0x5518 writes; several use virtual calls through object pointers and one uses a C runtime helper 0x4068e0 repeatedly, but none is an allocator wrapper or construction root under the stated static criterion. No runtime value or dynamic dispatch is claimed.

| item | value |
|---|---|
| exact mov ecx, 0x87f7e8 rows | 3691 |
| fake 0x87f7e9 rows | 0 |
| write at 0x40d1b2 | mov dword ptr [0x87f7e8], 0x7e1964 |
| read sites | 0x429331, 0x6933a4, both mov edx, dword ptr [0x87f7e8] |
| indirect calls | 0x42933e call dword ptr [edx], 0x6933b1 call dword ptr [edx + 0x48] |
| listed callers | 7, all zero vtable stores and zero 0x5518 writes |
| verdict | same vptr cell, callers non-construction |

Corpus _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows. Binary ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000, PE bytes only. Report _r297as/EVIDENCE_R297AS.md sha256 ac26d17cf9112c86fc0575f8082aaa21489357ce7de1e0a2fad90794b70da491.

Lead rule D script _r297as/lead/lead_ruleD.py recomputes 49 checks with 49 PASS and 0 FAIL. The dispatch attempt was refused at dispatch time because live MemAvailable fell below the dispatch threshold and MAX_SUBAGENTS became zero, so both work items were executed by the main session in one streaming pass. No subagent turn count is claimed. All reviewed files are LF with zero CR bytes and zero backtick characters. No gamemd launch, no dynamic claim, no whole-text detail disassembly, no gate or FACT_INDEX edit, no meta-audit and no orphan forensic process.
