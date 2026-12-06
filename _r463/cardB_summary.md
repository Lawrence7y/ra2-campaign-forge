# S463-R463-B cardB summary (executor hy4-free)

Card: /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/S463-R463-B.md
EXE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe; len=4825360 (0x49A110); SHA256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; expected_match=True
.text VA=0x401000 raw=0x1000 size=0x3E0000; imagebase=0x400000; sections=5

## Measured numbers
- XREF scan: chunk=0x10000, instructions=1394120, direct E8 calls=68253, lite_mode=True.
- Direct E8 calls to 0x7D0A20: 11; wrong anchor 0x7D0A21: 0; random anchor 0x7D0A22: 0.
- Membership in 0x7D0A20 set: 0x7CE02C=True, 0x7CDDDB=True, 0x7CDE0C=True, 0x7CE014=True.
- Raw e8ef290000: 1.
- Raw e8402c0000: 1.
- Raw e80f2c0000: 1.
- Anchor site 0x7CE02C delta +1 raw pattern count: 0.
- Anchor site 0x7CE02C delta +2 raw pattern count: 0.
- Anchor site 0x7CDDDB delta +1 raw pattern count: 0.
- Anchor site 0x7CDDDB delta +2 raw pattern count: 0.
- Anchor site 0x7CDE0C delta +1 raw pattern count: 0.
- Anchor site 0x7CDE0C delta +2 raw pattern count: 0.
- deadbeef: nonoverlap=0, overlapping=0; function-entry pattern: 2.
- 0x7CE014 shape=IMM_SMALL+IMM_GLOBAL+MEM_OTHER consts=['0x6'] globals=['0xb782b8'] stackargs=['dword ptr [ebp + 0x10]'] after_w=['ebx', 'edi', 'esi'] addesp=['0xc', '0xc', '0xc'] r461=[]
- 0x7CE02C shape=IMM_SMALL+IMM_GLOBAL+MEM_OTHER consts=['0x4'] globals=['0xb782c0'] stackargs=['dword ptr [ebp + 0x14]'] after_w=['ebx', 'edi', 'esi'] addesp=['0xc', '0xc'] r461=[]
- 0x7CDDDB shape=IMM_SMALL+REG(eax)+REG(eax) consts=['0x6'] globals=[] stackargs=[] after_w=[] addesp=['0x20'] r461=[]
- 0x7CDE0C shape=IMM_SMALL+REG(eax)+MEM_OTHER consts=['0x6'] globals=[] stackargs=['dword ptr [ebp - 8]'] after_w=[] addesp=['0x20'] r461=[]
- E8 recompute: 0x7CE014->0x7D0A20(e8072a0000), 0x7CE02C->0x7D0A20(e8ef290000), 0x7CDDDB->0x7D0A20(e8402c0000), 0x7CDE0C->0x7D0A20(e80f2c0000).

## Four-dimension comparison
SITE | PUSH_SHAPE | LENGTH_CONST | GLOBAL_ADDR | AFTER_CALL_WRITE_SET
0x7CE014 | IMM_SMALL+IMM_GLOBAL+MEM_OTHER | ['0x6'] | ['0xb782b8'] | ['ebx', 'edi', 'esi']
0x7CE02C | IMM_SMALL+IMM_GLOBAL+MEM_OTHER | ['0x4'] | ['0xb782c0'] | ['ebx', 'edi', 'esi']
0x7CDDDB | IMM_SMALL+REG(eax)+REG(eax) | ['0x6'] | [] | []
0x7CDE0C | IMM_SMALL+REG(eax)+MEM_OTHER | ['0x6'] | [] | []

## Conclusion: H2
Support:
- 0x7CE02C and 0x7CE014 share push shape IMM_SMALL+IMM_GLOBAL+MEM_OTHER and identical after-call write sets ['ebx', 'edi', 'esi']; neither has R461 sub/add writeback.
- 0x7CE014 forms=['IMM_SMALL(0x6)', 'IMM_GLOBAL(0xb782b8)', 'MEM([ebp+0x10])']; 0x7CE02C forms=['IMM_SMALL(0x4)', 'IMM_GLOBAL(0xb782c0)', 'MEM([ebp+0x14])']; values are parameterized (6/4, 0xB782B8/0xB782C0, [ebp+0x10]/[ebp+0x14]) but form is identical.
- 0x7CDDDB has NO R461 writeback []; 0x7CDE0C has NO R461 writeback []; both E8 bytes self-recompute to 0x7D0A20. Per card, R461 there would refute the distinct-form hypothesis, so its absence confirms it.
- XREF set contains all four sites; wrong/random anchors counts 0/0 vs real 11 (anti-control).
Against / caveats:
- Immediate values differ between 7CE014 and 7CE02C; that is parameterization, not a form change.
- Static window cannot prove runtime object identity inside 0x7D0A20.
Excluded:
- H1 excluded: 7CE02C/7CE014 lack R461 writeback, so not all three sites are one cursor style.
- H3 only partially true: runtime identity undecidable, but VA/bytes/xrefs/form are statically decidable, so not primary.
Still missing:
- Runtime register/object identity, callee semantics at 0x7D0A20, and whether [esi]/[esi+4] alias the pushed global buffer.

BASH_ROUNDS_USED: 6 (budget check + 3 failed probe/stop rounds + 1 successful forensics + 1 logic-fix rerun)
OVERTIME: NO (budget 80)
