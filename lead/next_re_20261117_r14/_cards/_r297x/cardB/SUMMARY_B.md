# R297X Card B summary: PAD vtable byte identity

VERDICT H1

Reason: no two seven-slot arrays are dword-identical; all four PE slot arrays match symbols.json exactly 7/7; collisions occur only within the two RTTI family pairs, so no whole array is shared and no PE/symbol disagreement exists.

vtable | class | RTTI pointer | PE slots | symbol match | unique slot indices
--- | --- | --- | --- | --- | ---
007E5BC4 | ?$DynamicVectorClass@PAD | 0x007FF5C8 | 0x0049EE10,0x0049EA30,0x0049EA70,0x0049E950,0x0049EB20,0x0049E980,0x0049E9A0 | 7/7 | [0, 2, 3, 4, 5]
007E5BE4 | ?$DynamicVectorClass@PAV?$DynamicVectorClass@PAD@@ | 0x007FF5F8 | 0x0049F040,0x0049EB50,0x0049ED30,0x0049E9B0,0x0049EDE0,0x0049E9E0,0x0049EA00 | 7/7 | [0, 2, 3, 4, 5]
007E5C04 | ?$VectorClass@PAV?$DynamicVectorClass@PAD@@ | 0x007FF628 | 0x0049EFF0,0x0049EB50,0x0049EB90,0x0049EC40,0x0049EC70,0x0049ECB0,0x0049EA00 | 7/7 | [0, 2, 3, 4, 5]
007E5C24 | ?$VectorClass@PAD | 0x00000000 | 0x0049EFA0,0x0049EA30,0x0049EE60,0x0049EF10,0x0049EF40,0x0049EF80,0x0049E9A0 | 7/7 | [0, 2, 3, 4, 5]

Shared-slot counts (positional equality), V1..V4:
V1: 7, 0, 0, 2
V2: 0, 7, 2, 0
V3: 0, 2, 7, 0
V4: 2, 0, 0, 7

Colliding pairs: 2 of 6; byte-identical span pairs: 0
Negative control 0x007E5C08: symbol hits 0, PE array matches 0, passed.

Input hashes: PE 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; symbols.json 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
RTTI/col dword note: the word at +28 matches the NEXT vtable col_va (V1->V2, V2->V3, V3->V4); V4 terminates with 0x00000000. Seven function slots at +0..+24 match symbols.json exactly 7/7.
Deliverable hashes are printed to stdout after all files are written.
