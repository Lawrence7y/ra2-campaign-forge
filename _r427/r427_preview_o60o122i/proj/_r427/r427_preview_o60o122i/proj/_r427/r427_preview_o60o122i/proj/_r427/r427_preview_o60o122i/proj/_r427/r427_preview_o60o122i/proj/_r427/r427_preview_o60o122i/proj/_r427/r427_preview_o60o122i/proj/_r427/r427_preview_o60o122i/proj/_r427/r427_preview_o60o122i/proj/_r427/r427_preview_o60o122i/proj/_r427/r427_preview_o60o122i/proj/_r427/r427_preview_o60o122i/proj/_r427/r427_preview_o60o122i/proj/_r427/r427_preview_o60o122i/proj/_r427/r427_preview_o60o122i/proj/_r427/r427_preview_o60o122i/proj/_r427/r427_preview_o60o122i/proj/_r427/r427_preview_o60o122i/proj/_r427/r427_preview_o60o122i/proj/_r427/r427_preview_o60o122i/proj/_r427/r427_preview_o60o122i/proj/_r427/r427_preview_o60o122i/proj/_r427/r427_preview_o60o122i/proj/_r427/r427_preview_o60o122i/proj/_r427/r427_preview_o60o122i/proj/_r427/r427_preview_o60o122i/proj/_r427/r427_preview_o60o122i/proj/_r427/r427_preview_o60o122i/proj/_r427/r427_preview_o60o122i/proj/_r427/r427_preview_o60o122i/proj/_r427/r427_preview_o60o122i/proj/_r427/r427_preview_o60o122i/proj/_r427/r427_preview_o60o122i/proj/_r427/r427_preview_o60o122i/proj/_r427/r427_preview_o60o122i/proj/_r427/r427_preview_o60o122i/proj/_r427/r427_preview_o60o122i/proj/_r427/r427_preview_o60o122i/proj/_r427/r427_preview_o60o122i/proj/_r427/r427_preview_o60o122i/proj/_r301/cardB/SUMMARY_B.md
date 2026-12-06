# R301 Card B Summary

Script: _r301/cardB/evidence.py
Report: _r301/cardB/result.txt

H1: derived vtable keeps the shared base slot0 0x4C9150 and vtable-4 RTTI stays a base interface COL (INoticeSink 0x7FAFC0 or INoticeSource 0x7FB160).
H2: derived vtable replaces slot0 with a distinct own body and vtable-4 RTTI is the derived class COL.

## Verdict: H2

Both derived classes replace the shared interface slot0 with different own bodies, and both vtable-4 entries are their own class COL, not the base interface COL. No runtime dispatch or inheritance-order claim is made.

## Symbol filter (evidence section 1)

- bases include INoticeSink: 83 classes; bases include INoticeSource: 80 classes.
- LoadProgressMgr: kind V, type_descriptor_va 00829898, col_va 00804F10, vtable_va 007ECF64, vfunc_count 1, vfuncs 00554400, bases LoadProgressMgr + INoticeSink.
- ProgressScreenClass: kind V, type_descriptor_va 00836E90, col_va 00808180, vtable_va 007F0064, vfunc_count 1, vfuncs 00643E80, bases ProgressScreenClass + INoticeSource.

## PE vtable reads (evidence section 2)

- 007ECF64 (.rdata, file offset 003ECF60): vtable-4 00804F10 (bytes 104F8000), slot0 00554400 (00445500), slot1 00000000, slot2 404E0000. slot0 equals symbols vfunc and 0x554400; not 0x643E80.
- 007F0064 (.rdata, file offset 003F0060): vtable-4 00808180 (bytes 80818000), slot0 00643E80 (803E6400), slot1 00000000, slot2 404E0000. slot0 equals symbols vfunc and 0x643E80; not 0x554400.

## RTTI resolution (evidence section 3)

- 007ECF60 dword resolves to LoadProgressMgr (col_va 00804F10), not to INoticeSink COL 007FAFC0. RTTI_is_derived_COL=True, RTTI_is_base_COL=False.
- 007F0060 dword resolves to ProgressScreenClass (col_va 00808180), not to INoticeSource COL 007FB160. RTTI_is_derived_COL=True, RTTI_is_base_COL=False.
- COL reads at 00804F10 / 00808180 are 16 bytes each with TD pointers 00829898 / 00836E90 at offset 12.

## TSV one-pass census (evidence section 4, 1392706 lines and rows)

- direct E8/E9 into 00554400: 0. operand-token mentions 0.
- direct E8/E9 into 00643E80: 3 (0068476B, 00684A86, 00684BF9). operand-token mentions 3.
- immediate stores of 007ECF64: 2 (00552A5A, 00552AD4).
- immediate stores of 007F0064: 3 (006429A5, 00642A23, 00642A36).
- negative call targets 00554401 and 00643E81: 0 decoded hits, 0 token mentions each.
- negative store targets 007ECF65 and 007F0065: 0 hits, 0 token mentions each.

## Ret-bounded bodies (evidence section 5)

- 00554400: 14 instructions, 40 bytes, 00554400..00554425, raw 8BC1817C2404AE110000751C8B40608B0D0C73880085C0740A8B116A016A0050FF5204B001C20800, sha256 7142eb48faff96cc3a1392832b4175201e583a5d8d4efba14a6a2d96e8c9b99a.
- 00643E80: 3 instructions, 10 bytes, 00643E80..00643E87, raw 8B442404894104C20400, sha256 01caaa228fe4f4c7fe4269994a79702b290762107c5e6b67c17e8d8525fc7585.
- 004C9150 baseline: 2 instructions, 3 bytes, 004C9150..004C9152, raw 33C0C3, sha256 4bc724f3b1d0caf4fe369c18cba3102e6c4ea057f63fe1587e3973134a7f755e.
- derived bodies byte-identical to each other: False; to 0x4C9150: False for both.

## Controls

- Positive: derived slot0 equals symbols vfunc = True; symbols vfunc equals target body = True; derived col_va equals read VA = True; call or store hits present = True. PASS.
- Negative: 00554401, 00643E81, 007ECF65, 007F0065; decoded call hits 0, immediate store hits 0, token mentions 0. PASS.
- result.txt LF only, CR 0, backticks 0, final sha256 equals sha256 of all preceding bytes.

## Hashes

- result_sha256: see result.txt final line result_sha256=8cd9b936ae40ed843a13536dd644f5bb27e897eda71c887113df47140ba289d0.
- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
- symbols.json sha256: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.
- TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e.
- card sha256: 33732b18dba34cf2fe13986d6d22f81c546a71d7fcea4672438fb808d29f9d50.

## Turn count

35 turns used (budget 80). No gamemd.exe execution, no whole-text capstone detail mode, bounded PE reads and one streaming TSV pass.
