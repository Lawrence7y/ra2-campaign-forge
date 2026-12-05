# R323T evidence: parent-slot vptr peers and downstream body closure

Input hashes and row count:
- insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows.
- gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
- symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

Question A: whether the parent slots ESI+0x6cc and ESI+0x734 have distinct vptr-write peers before the store pairs in body 0x6691ce..0x66b8ee. Final verdict H1, corrected from the narrow executor criterion.

Decoded rows:
- 0x665fe8 e8f31be1ff call 0x477be0, strict parent ret body 0x665647..0x667a26.
- 0x665ff9 c786cc060000d84d7e00 mov dword ptr [esi + 0x6cc], 0x7e4dd8, same strict parent ret body, base esi.
- 0x66607d e85e1be1ff call 0x477be0, strict parent ret body 0x665647..0x667a26.
- 0x66608e c78634070000d84d7e00 mov dword ptr [esi + 0x734], 0x7e4dd8, same strict parent ret body, base esi.

The two constructor calls are distinct addresses and precede the two distinct slot writes in static address order. Symbols map vtable 0x7e4db8 to ?$VectorClass@H. The strict-body split claimed by executor card A was therefore too narrow: it tested only an adjacent literal vptr store and missed distinct constructor-call peers. Lead recomputation _r323/lead/ruleD_recompute_t_auditA.json passed 24 of 24 checks, including both call targets, both slot offsets and immediates, shared parent body bounds, distinct peer addresses, fake-address controls and symbol mapping. Executor card A's other quantities are retained: 305 direct E8 calls in body 0x6691ce..0x66b8ee, 22 unique targets, and zero call targets that are decoded slot writes.

Question B: whether direct-E8-reachable ret-bounded bodies from 0x477be0 or 0x477c15 write 0x7e4e78 to the same syntactic base as the 0x7e4db8 store at 0x477bf8. Final verdict H2.

Executor-card graph found seven edges, eight reached nodes, four ret-bounded nodes, zero 0x7e4e78 stores in reached bodies, zero same-base pairs and one indirect call at 0x7c94b3. Auditor-card graph used a narrower ret window and found four edges, six reached nodes, five ret-bounded nodes, zero 0x7e4e78 stores, zero same-base pairs and zero indirect call or jmp rows. Both口径 agree on the decisive observation: no reached body supplies the constructor-pair store. Lead rule-D recomputation _r323/lead/ruleD_recompute_t.json passed 32 of 32 checks for the executor-card quantities. The 0x7e4e78 stores at 0x477a5a and 0x477df3 lie outside both reachable closures.

Controls: all three input hashes match; row count matches; PE anchors at 0x477bf8, 0x477c15 and 0x7c8e17 decode to the expected bytes; fake addresses 0x477c16 and 0x66a9d7 are absent; all evidence files are LF only with zero CR and zero backticks. No gamemd.exe launch, no whole-text detail disassembly, no gate or FACT_INDEX edit, and no orphan forensic process.

Free HY4 accounting: executor tasks 2008 and 2009 requested 80 turns, reported 38 and 20 actual turns, 7.83 and 7.00 minutes, no OVERTIME; auditor task 2010 requested 80 turns, reported 18 turns, 4.27 minutes, no OVERTIME. Rule D overruled executor A's H2 on question A after the auditor supplied the two distinct constructor-call peers and the lead session independently recomputed them.
