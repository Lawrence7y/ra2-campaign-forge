# R297W Static evidence: callee cleanup premise refuted and PAD RTTI split

Round R297W static-only continuation after a harness restart. Two questions were answered from static files on t628. Q1: are all 18 callee targets of 0x49db00..0x49e3a9 stdcall style with c2 ret imm16 and no caller cleanup? Q2: do the two PAD vptr immediates 0x7e5c24 and 0x7e5c04 denote the same RTTI type despite the shared slot0 code template?

Corpus hashes verified before work: _r281_lead/insn.tsv 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, ra2bench/gamemd.exe 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, out/reverse/symbols.json 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688. ImageBase 0x400000, five PE sections. No gamemd.exe launch, no whole-text Capstone detail disassembly, no gate or FACT_INDEX edits.

## Verdicts

Q1 H2. There are 47 direct call rows to 17 unique targets in the range, not 18 all-stdcall targets. Ten unique targets return c2 imm16; seven return c3: 0x431b80, 0x43ae50, 0x7b4620, 0x7c8e17, 0x7c8ef4, 0x7c9cc2, 0x7ca489. Nineteen call sites have post-call add esp or lea esp within the next three rows. The weighted c2 imm16 total is 232 bytes. Applying all 232 as callee cleanup to the prior residuals gives 212, 204, 196, 188, 180 and 172 instead of zeros; whole-function esp dataflow is not closed and no closure claim is made.

Q2 H1. The two PAD vptr immediates are distinct vtables with distinct RTTI. Vtable 0x7e5c24 has vtable[-1]=0x7ff628, symbols.json class name ?$VectorClass@PAD, and slot0=0x49efa0. Vtable 0x7e5c04 has vtable[-1]=0x7ff5f8, symbols.json class name ?$VectorClass@PAV?$DynamicVectorClass@PAD@@, and slot0=0x49eff0. Both slot0 values are in the known four-body set, but the two vtables have different slot0 entries. The shared slot0 code template therefore does not establish object-type identity. No constructor, destructor, runtime execution-order or dynamic dispatch claim is made.

## Controls and lead recomputation

Lead rule-D recomputation is in lead/next_re_20261117_r14/_r297w/lead_recompute.py and lead_recompute.txt. It independently reproduced input hashes, 47 calls, 17 unique targets, 10 c2 targets, 7 c3 targets, weighted imm16 232, residual additions, two RTTI pointers, two symbol names from symbols.json classes, two slot0 values, fake vtable 0x7e5c08 with slot0 0x49eb50 outside the known set, positive call 0x49db13 with PE bytes e8d85efdff matching TSV, and fake call 0x49db14 without an E8 at its address.

Executor A task 1648 used work/cn:hy4flash-free with 80 requested turns and delivered 13 turns and 174 seconds, no overtime. Executor B task 1649 used the same free model with 80 requested turns and delivered 26 turns and 176 seconds, no overtime. Audit task 1650 used work/cn:deepseek-v4.1-flash and was interrupted by harness restart at 0 turns and 9.2 minutes with OVERTIME and no artifacts; its conclusion was not used. All audit-relevant numeric claims were recomputed by the lead.

## Artifacts

lead/next_re_20261117_r14/_r297w/cardA/evidence.py sha256 4d98a771c91f59eb76cb2c69303144638c037b7edc60e2eaaeb131e56bee9cb9
lead/next_re_20261117_r14/_r297w/cardA/result.txt sha256 130e8be15e230f4afe4ffddc2ff1907cd172ffe4b54640b5effc6e0c41cdbf82
lead/next_re_20261117_r14/_r297w/cardA/SUMMARY_A.md sha256 158e8bc30216f54653dba7a07df965bd34aacfde015b6ee68828f55b09c75ba5
lead/next_re_20261117_r14/_r297w/cardB/evidence.py sha256 4c76331dc348f66c51ab9a9bc2f21347a485233cba386f49df8c586ef4214f43
lead/next_re_20261117_r14/_r297w/cardB/result.txt sha256 3ccf254f5c6d9309123d7b48b71111a1196ffcc039dd6089b7b8f6c4ae600468
lead/next_re_20261117_r14/_r297w/cardB/SUMMARY_B.md sha256 2390029ec16251ae13954c9eb05bf33e4da70aa7f8200a8390b1bd5f0ef1c407
lead/next_re_20261117_r14/_r297w/lead_recompute.py sha256 41e66bd5e367a7efb8c9c4bd86ee4d23ed817acb53cd2b400964e85849f0fcc7
lead/next_re_20261117_r14/_r297w/lead_recompute.txt sha256 dea7500e8d073a6e2baf8ce494e731e6790878d769127bd38e21e1b9111ec9ba
lead/next_re_20261117_r14/_r297w/gate_final.txt sha256 2980514014c737bcdb84356f2962966f207d43b510ccdc1f31db6337f682667e
