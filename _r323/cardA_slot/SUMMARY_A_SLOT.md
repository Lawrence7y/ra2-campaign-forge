# R323 Card A Summary: vtable slot identity

## Verdict

H1. The PE bytes at 0x7e4e78 enumerate exactly seven nonzero dwords before the first zero, and these seven dwords exactly equal the seven vfuncs recorded under symbols.json class ?$DynamicVectorClass@H (vtable_va 007E4E78). All three +8 dispatch sites resolve to 0x477e10, which is vfunc index 2 of that named class and is present as a TSV entry row.

The +0x3c8 site at 0x70975d is separately classified OUT_OF_RANGE for both candidates: byte offset 0x3c8 exceeds the seven-slot vtable at 0x7e4e78 (last slot ends at byte offset 0x1c) and also exceeds the 55-slot vtable at 0x7e4db8 (last slot ends at byte offset 0xdc). This is static metadata and slot analysis only. It makes no claim of runtime execution or object identity.

## Vtable slot table

Candidate 0x7e4e78, file offset 0x3e4e78, first-zero byte offset 0x1c, slot count 7:

  slot[0] offset 0x0 value 0x477b10 TSV entry yes
  slot[1] offset 0x4 value 0x477c30 TSV entry yes
  slot[2] offset 0x8 value 0x477e10 TSV entry yes
  slot[3] offset 0xc value 0x477840 TSV entry yes
  slot[4] offset 0x10 value 0x477f10 TSV entry yes
  slot[5] offset 0x14 value 0x477870 TSV entry yes
  slot[6] offset 0x18 value 0x477890 TSV entry yes

Candidate 0x7e4db8, file offset 0x3e4db8, first-zero byte offset 0xdc, slot count 55. Full enumeration is in result.txt. Its +8 slot is 0x477c70; +0x3c8 is OUT_OF_RANGE because only 55 dwords precede the terminating zero.

## Class record

  name: ?$DynamicVectorClass@H
  kind: V
  type_descriptor_va: 0081C058
  col_va: 007FCFC8
  vtable_va: 007E4E78
  vfunc_count: 7
  bases: ?$DynamicVectorClass@H, ?$VectorClass@H
  vfuncs: 00477B10, 00477C30, 00477E10, 00477840, 00477F10, 00477870, 00477890
  exact list equality with PE dwords: true

A second candidate class at 0x7e4db8, ?$VectorClass@H, has vfunc_count 7 while PE enumeration gives 55 slots, so exact list equality is false. This does not change the H1 verdict for the four dispatch sites because the literal store anchors write 0x7e4e78 at 0x59aa1f and 0x70960d.

## Dispatch resolution

  0x59aaaf +8 -> 0x7e4e78 slot[2] 0x477e10; named class ?$DynamicVectorClass@H; named vfunc index 2; TSV entry yes
  0x59ac02 +8 -> 0x7e4e78 slot[2] 0x477e10; named class ?$DynamicVectorClass@H; named vfunc index 2; TSV entry yes
  0x7096e4 +8 -> 0x7e4e78 slot[2] 0x477e10; named class ?$DynamicVectorClass@H; named vfunc index 2; TSV entry yes
  0x70975d +0x3c8 -> OUT_OF_RANGE for 0x7e4e78 and OUT_OF_RANGE for 0x7e4db8

## Hashes and controls

  TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e pass
  TSV rows 1392706 pass
  PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 pass
  SYM sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 pass
  PE image base 0x400000 pass
  Symbol count 988 pass
  PE anchor 0x7e4e78 first dword 0x477b10 pass
  PE anchor 0x7e4db8 first dword 0x478630 pass
  Fake address 0x7eafd exact-token TSV hits 0 pass
  result.txt CR bytes 0 and backtick bytes 0 pass

## Requested versus actual turn count

Requested budget 80 turns. Actual main-session tool turns used before delivery: 13 including the final write. No gamemd.exe launch; all evidence is static.
