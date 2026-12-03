# R295 round16 A: callerless vt store reachability and semantic entries

CALLERLESS_VERDICT=H1
CROSS_TYPE_VERDICT=H1

## Measured numbers
pe_sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
corpus_sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e lines=1392706
tables=23 slot_entries=161 slot_target_distinct=121
stores=89 distinct_store_bodies=55 callerless=48 caller_having=41 distinct_caller_bodies=37
callerless_bodies_in_slot_targets=22 max_distinct_names=7 bodies_with_names_ge_2=17
checks_passed=17/17

## Controls
positive card_synthetic=0x7ee94c real_slot_membership=NO owner_table_slot_absent
positive forced_real_slot=0x5cebd0 in_slot_targets=YES owner_table=0x7ee938
negative 0x7eeb00 rtti=FAIL rtti_tables=0 slot_membership=NO

## A1 callerless store body semantic entry and slot membership
body start-end | prev_ret | semantic_entry | slot161 | sevenslot | stores | owner_tables
0x5cb3d2-6075383 | 0x5cb3d1 | 0x5cb3e0 | NO | NO | 1 | NONE
0x5cb530-6075745 | 0x5cb52f | 0x5cb540 | YES | YES | 1 | 0x7ee814
0x5cb745-6076290 | 0x5cb744 | 0x5cb750 | NO | NO | 2 | NONE
0x5cc2e1-6079266 | 0x5cc2e0 | 0x5cc2f0 | NO | NO | 2 | NONE
0x5cc817-6080585 | 0x5cc816 | 0x5cc820 | NO | NO | 2 | NONE
0x5cca11-6081566 | 0x5cca10 | 0x5cca20 | NO | NO | 1 | NONE
0x5cce34-6082178 | 0x5cce33 | 0x5cce40 | NO | NO | 2 | NONE
0x5cd39c-6083512 | 0x5cd39b | 0x5cd3a0 | NO | NO | 2 | NONE
0x5cd56c-6084226 | 0x5cd56b | 0x5cd570 | NO | NO | 2 | NONE
0x5ce7a3-6088653 | 0x5ce7a2 | 0x5ce7b0 | NO | NO | 2 | NONE
0x5ceb51-6089597 | 0x5ceb50 | 0x5ceb60 | YES | YES | 1 | 0x7ee8e8
0x5ceb7e-6089669 | 0x5ceb7d | 0x5ceb80 | YES | YES | 2 | 0x7ee910
0x5cebc6-6089749 | 0x5cebc5 | 0x5cebd0 | YES | YES | 2 | 0x7ee938
0x5cec16-6089829 | 0x5cec15 | 0x5cec20 | YES | YES | 2 | 0x7ee960
0x5cec66-6089900 | 0x5cec65 | 0x5cec70 | YES | YES | 2 | 0x7ee988
0x5cecad-6089989 | 0x5cecac | 0x5cecb0 | YES | YES | 2 | 0x7ee9b0
0x5ced06-6090043 | 0x5ced05 | 0x5ced10 | YES | YES | 2 | 0x7ee9d8
0x5ced3c-6090091 | 0x5ced3b | 0x5ced40 | YES | YES | 2 | 0x7eea00
0x5ced6c-6090144 | 0x5ced6b | 0x5ced70 | YES | YES | 2 | 0x7eea2c
0x5d16b4-6100742 | 0x5d16b3 | 0x5d16c0 | YES | YES | 1 | 0x7eeb74
0x5d1707-6100822 | 0x5d1706 | 0x5d1710 | YES | YES | 1 | 0x7eeb54
0x5d1757-6100902 | 0x5d1756 | 0x5d1760 | YES | YES | 1 | 0x7eeb94
0x5d17a7-6100982 | 0x5d17a6 | 0x5d17b0 | YES | YES | 1 | 0x7eeb34
0x5d17f7-6101062 | 0x5d17f6 | 0x5d1800 | YES | YES | 1 | 0x7eebb4
0x5d1847-6101142 | 0x5d1846 | 0x5d1850 | YES | YES | 1 | 0x7eeb14
0x5d1897-6101222 | 0x5d1896 | 0x5d18a0 | YES | YES | 1 | 0x7eeab4
0x5d18e7-6101302 | 0x5d18e6 | 0x5d18f0 | YES | YES | 1 | 0x7eea94
0x5d1937-6101382 | 0x5d1936 | 0x5d1940 | YES | YES | 1 | 0x7eead4
0x5d1987-6101462 | 0x5d1986 | 0x5d1990 | YES | YES | 1 | 0x7eea74
0x5d19d7-6101542 | 0x5d19d6 | 0x5d19e0 | YES | YES | 1 | 0x7eeaf4
0x5d1a27-6101622 | 0x5d1a26 | 0x5d1a30 | YES | YES | 1 | 0x7eea54
0x65879c-6654080 | 0x65879b | 0x6587a0 | NO | NO | 2 | NONE

## A2 caller body semantic entry, raw bytes, decoded instructions, stores covered, distinct RTTI names
caller=0x40d1b0-4248062 prev_ret=0x40d1a5 entry=0x40d1b0
raw16=5657c705e8f7870064197e00c705004d
decoded8=0x40d1b0 56 push esi; 0x40d1b1 57 push edi; 0x40d1b2 c705e8f7870064197e00 mov dword ptr [0x87f7e8], 0x7e1964; 0x40d1bc c705004d88005c197e00 mov dword ptr [0x884d00], 0x7e195c; 0x40d1c6 be844b8800 mov esi, 0x884b84; 0x40d1cb bf04000000 mov edi, 4; 0x40d1d0 81ee940f0000 sub esi, 0xf94; 0x40d1d6 6860d24000 push 0x40d260
stores=2 vts=0x7eeb74 distinct_vts=1 distinct_names=1 names=.?AV?$VectorClass@VPoint2D@@@@
caller=0x40d290-4248302 prev_ret=0x40d286 entry=0x40d290
raw16=538bd95657c70364197e00c783185500
decoded8=0x40d290 53 push ebx; 0x40d291 8bd9 mov ebx, ecx; 0x40d293 56 push esi; 0x40d294 57 push edi; 0x40d295 c70364197e00 mov dword ptr [ebx], 0x7e1964; 0x40d29b c783185500005c197e00 mov dword ptr [ebx + 0x5518], 0x7e195c; 0x40d2a5 8db39c530000 lea esi, [ebx + 0x539c]; 0x40d2ab bf04000000 mov edi, 4
stores=2 vts=0x7eeb74 distinct_vts=1 distinct_names=1 names=.?AV?$VectorClass@VPoint2D@@@@
caller=0x4f1cdb-5185844 prev_ret=0x4f1cda entry=0x4f1cdb
raw16=6a70e835712d008be883c4043beb896c
decoded8=0x4f1cdb 6a70 push 0x70; 0x4f1cdd e835712d00 call 0x7c8e17; 0x4f1ce2 8be8 mov ebp, eax; 0x4f1ce4 83c404 add esp, 4; 0x4f1ce7 3beb cmp ebp, ebx; 0x4f1ce9 896c242c mov dword ptr [esp + 0x2c], ebp; 0x4f1ced 74e0 je 0x4f1ccf; 0x4f1cef 57 push edi
stores=6 vts=0x7ee8e8,0x7ee988,0x7ee9b0,0x7eea2c,0x7eebe4 distinct_vts=5 distinct_names=5 names=.?AV?$DynamicVectorClass@PAVMSSfx@@@@|.?AVMSAnim@@|.?AVMSBinkAnim@@|.?AVMSPCXAnim@@|.?AVMSVQAnim@@
caller=0x4f2140-5185937 prev_ret=0x4f2134 entry=0x4f2140
raw16=568bf18d4e04e855f90d0068c8418200
decoded8=0x4f2140 56 push esi; 0x4f2141 8bf1 mov esi, ecx; 0x4f2143 8d4e04 lea ecx, [esi + 4]; 0x4f2146 e855f90d00 call 0x5d1aa0; 0x4f214b 68c8418200 push 0x8241c8; 0x4f2150 8d4e4c lea ecx, [esi + 0x4c]; 0x4f2153 e8d8242c00 call 0x7b4630; 0x4f2158 68c0418200 push 0x8241c0
stores=1 vts=0x7eebe4 distinct_vts=1 distinct_names=1 names=.?AV?$DynamicVectorClass@PAVMSSfx@@@@
caller=0x4f2f0b-5189737 prev_ret=0x4f2f0a entry=0x4f2f10
raw16=8b44240481ecdc000000535556578bf1
decoded8=0x4f2f10 8b442404 mov eax, dword ptr [esp + 4]; 0x4f2f14 81ecdc000000 sub esp, 0xdc; 0x4f2f1a 53 push ebx; 0x4f2f1b 55 push ebp; 0x4f2f1c 56 push esi; 0x4f2f1d 57 push edi; 0x4f2f1e 8bf1 mov esi, ecx; 0x4f2f20 50 push eax
stores=1 vts=0x7ee910 distinct_vts=1 distinct_names=1 names=.?AVMSShapeAnim@@
caller=0x4f345c-5191162 prev_ret=0x4f345b entry=0x4f3460
raw16=518b4424085355565733db8bf150895c
decoded8=0x4f3460 51 push ecx; 0x4f3461 8b442408 mov eax, dword ptr [esp + 8]; 0x4f3465 53 push ebx; 0x4f3466 55 push ebp; 0x4f3467 56 push esi; 0x4f3468 57 push edi; 0x4f3469 33db xor ebx, ebx; 0x4f346b 8bf1 mov esi, ecx
stores=2 vts=0x7ee8e8,0x7eea2c distinct_vts=2 distinct_names=2 names=.?AVMSAnim@@|.?AVMSPCXAnim@@
caller=0x4f3793-5191730 prev_ret=0x4f3792 entry=0x4f37a0
raw16=83ec6c5356578b7c247c8bf157e85e03
decoded8=0x4f37a0 83ec6c sub esp, 0x6c; 0x4f37a3 53 push ebx; 0x4f37a4 56 push esi; 0x4f37a5 57 push edi; 0x4f37a6 8b7c247c mov edi, dword ptr [esp + 0x7c]; 0x4f37aa 8bf1 mov esi, ecx; 0x4f37ac 57 push edi; 0x4f37ad e85e030000 call 0x4f3b10
stores=1 vts=0x7ee9b0 distinct_vts=1 distinct_names=1 names=.?AVMSVQAnim@@
caller=0x5add10-5955038 prev_ret=0x5add09 entry=0x5add10
raw16=81ece000000053578bf98d4c240ce87d
decoded8=0x5add10 81ece0000000 sub esp, 0xe0; 0x5add16 53 push ebx; 0x5add17 57 push edi; 0x5add18 8bf9 mov edi, ecx; 0x5add1a 8d4c240c lea ecx, [esp + 0xc]; 0x5add1e e87d3d0200 call 0x5d1aa0; 0x5add23 8d4c245c lea ecx, [esp + 0x5c]; 0x5add27 e8a4100200 call 0x5cedd0
stores=7 vts=0x7eea54,0x7eea74,0x7eea94,0x7eeab4,0x7eead4,0x7eeaf4,0x7eebe4 distinct_vts=7 distinct_names=7 names=.?AV?$DynamicVectorClass@PAVMSAnimEntry@@@@|.?AV?$DynamicVectorClass@PAVMSSfx@@@@|.?AV?$DynamicVectorClass@PAVMSSfxEntry@@@@|.?AV?$DynamicVectorClass@PAVMapStage@@@@|.?AV?$VectorClass@PAVMSAnimEntry@@@@|.?AV?$VectorClass@PAVMSSfxEntry@@@@|.?AV?$VectorClass@PAVMapStage@@@@
caller=0x5ade20-5955338 prev_ret=0x5ade1b entry=0x5ade20
raw16=81ece00000005356578bf28bf9568d4c
decoded8=0x5ade20 81ece0000000 sub esp, 0xe0; 0x5ade26 53 push ebx; 0x5ade27 56 push esi; 0x5ade28 57 push edi; 0x5ade29 8bf2 mov esi, edx; 0x5ade2b 8bf9 mov edi, ecx; 0x5ade2d 56 push esi; 0x5ade2e 8d4c2410 lea ecx, [esp + 0x10]
stores=7 vts=0x7eea54,0x7eea74,0x7eea94,0x7eeab4,0x7eead4,0x7eeaf4,0x7eebe4 distinct_vts=7 distinct_names=7 names=.?AV?$DynamicVectorClass@PAVMSAnimEntry@@@@|.?AV?$DynamicVectorClass@PAVMSSfx@@@@|.?AV?$DynamicVectorClass@PAVMSSfxEntry@@@@|.?AV?$DynamicVectorClass@PAVMapStage@@@@|.?AV?$VectorClass@PAVMSAnimEntry@@@@|.?AV?$VectorClass@PAVMSSfxEntry@@@@|.?AV?$VectorClass@PAVMapStage@@@@
caller=0x5ae591-5957072 prev_ret=0x5ae590 entry=0x5ae5a0
raw16=568bf18d8ec8000000e8426120008d4e
decoded8=0x5ae5a0 56 push esi; 0x5ae5a1 8bf1 mov esi, ecx; 0x5ae5a3 8d8ec8000000 lea ecx, [esi + 0xc8]; 0x5ae5a9 e842612000 call 0x7b46f0; 0x5ae5ae 8d4e50 lea ecx, [esi + 0x50]; 0x5ae5b1 e8aa080200 call 0x5cee60; 0x5ae5b6 8bce mov ecx, esi; 0x5ae5b8 e873350200 call 0x5d1b30
stores=3 vts=0x7eeab4,0x7eead4,0x7eeaf4 distinct_vts=3 distinct_names=3 names=.?AV?$VectorClass@PAVMSAnimEntry@@@@|.?AV?$VectorClass@PAVMSSfxEntry@@@@|.?AV?$VectorClass@PAVMapStage@@@@
caller=0x5be9db-6023716 prev_ret=0x5be9da entry=0x5be9e0
raw16=538bd956578db3ec530000bf04000000
decoded8=0x5be9e0 53 push ebx; 0x5be9e1 8bd9 mov ebx, ecx; 0x5be9e3 56 push esi; 0x5be9e4 57 push edi; 0x5be9e5 8db3ec530000 lea esi, [ebx + 0x53ec]; 0x5be9eb bf04000000 mov edi, 4; 0x5be9f0 6860d24000 push 0x40d260; 0x5be9f5 81ee940f0000 sub esi, 0xf94
stores=2 vts=0x7eeb74 distinct_vts=1 distinct_names=1 names=.?AV?$VectorClass@VPoint2D@@@@
caller=0x5ceef0-6090968 prev_ret=0x5ceee3 entry=0x5ceef0
raw16=81ecc400000053558be956578d4c2468
decoded8=0x5ceef0 81ecc4000000 sub esp, 0xc4; 0x5ceef6 53 push ebx; 0x5ceef7 55 push ebp; 0x5ceef8 8be9 mov ebp, ecx; 0x5ceefa 56 push esi; 0x5ceefb 57 push edi; 0x5ceefc 8d4c2468 lea ecx, [esp + 0x68]; 0x5cef00 896c2420 mov dword ptr [esp + 0x20], ebp
stores=3 vts=0x7eeb14,0x7eeb34,0x7eeb54 distinct_vts=3 distinct_names=3 names=.?AV?$DynamicVectorClass@PAVMSTextEntry@@@@|.?AV?$DynamicVectorClass@PAVMapSelection@@@@|.?AV?$DynamicVectorClass@VPoint2D@@@@
caller=0x5cf5ea-6092462 prev_ret=0x5cf5e9 entry=0x5cf5f0
raw16=53568bf133db578b465485c07e228b46
decoded8=0x5cf5f0 53 push ebx; 0x5cf5f1 56 push esi; 0x5cf5f2 8bf1 mov esi, ecx; 0x5cf5f4 33db xor ebx, ebx; 0x5cf5f6 57 push edi; 0x5cf5f7 8b4654 mov eax, dword ptr [esi + 0x54]; 0x5cf5fa 85c0 test eax, eax; 0x5cf5fc 7e22 jle 0x5cf620
stores=3 vts=0x7eeb74,0x7eeb94,0x7eebb4 distinct_vts=3 distinct_names=3 names=.?AV?$VectorClass@PAVMSTextEntry@@@@|.?AV?$VectorClass@PAVMapSelection@@@@|.?AV?$VectorClass@VPoint2D@@@@
caller=0x5d8229-6128227 prev_ret=0x5d8228 entry=0x5d8230
raw16=6a40e8e00b1f0083c40485c074288b4c
decoded8=0x5d8230 6a40 push 0x40; 0x5d8232 e8e00b1f00 call 0x7c8e17; 0x5d8237 83c404 add esp, 4; 0x5d823a 85c0 test eax, eax; 0x5d823c 7428 je 0x5d8266; 0x5d823e 8b4c2418 mov ecx, dword ptr [esp + 0x18]; 0x5d8242 8b542414 mov edx, dword ptr [esp + 0x14]; 0x5d8246 51 push ecx
stores=1 vts=0x7ee814 distinct_vts=1 distinct_names=1 names=.?AVUnholyAlliance@@
caller=0x63f6b0-6551334 prev_ret=0x63f6a9 entry=0x63f6b0
raw16=53568bf1e8a732010033db8d8e141500
decoded8=0x63f6b0 53 push ebx; 0x63f6b1 56 push esi; 0x63f6b2 8bf1 mov esi, ecx; 0x63f6b4 e8a7320100 call 0x652960; 0x63f6b9 33db xor ebx, ebx; 0x63f6bb 8d8e14150000 lea ecx, [esi + 0x1514]; 0x63f6c1 889e0c150000 mov byte ptr [esi + 0x150c], bl; 0x63f6c7 e874950800 call 0x6c8c40
stores=2 vts=0x7eeb54 distinct_vts=1 distinct_names=1 names=.?AV?$DynamicVectorClass@VPoint2D@@@@
caller=0x6404a1-6554827 prev_ret=0x6404a0 entry=0x6404b0
raw16=568bf1e848270100f644240801740956
decoded8=0x6404b0 56 push esi; 0x6404b1 8bf1 mov esi, ecx; 0x6404b3 e848270100 call 0x652c00; 0x6404b8 f644240801 test byte ptr [esp + 8], 1; 0x6404bd 7409 je 0x6404c8; 0x6404bf 56 push esi; 0x6404c0 e878861800 call 0x7c8b3d; 0x6404c5 83c404 add esp, 4
stores=2 vts=0x7eeb74 distinct_vts=1 distinct_names=1 names=.?AV?$VectorClass@VPoint2D@@@@
caller=0x652960-6630397 prev_ret=0x65295e entry=0x652960
raw16=83ec08535556578bf1e8c25de5ff33db
decoded8=0x652960 83ec08 sub esp, 8; 0x652963 53 push ebx; 0x652964 55 push ebp; 0x652965 56 push esi; 0x652966 57 push edi; 0x652967 8bf1 mov esi, ecx; 0x652969 e8c25de5ff call 0x4a8730; 0x65296e 33db xor ebx, ebx
stores=1 vts=0x7eeb74 distinct_vts=1 distinct_names=1 names=.?AV?$VectorClass@VPoint2D@@@@
caller=0x656892-6646458 prev_ret=0x656891 entry=0x6568a0
raw16=83ec14535556578b7c24288be957896c
decoded8=0x6568a0 83ec14 sub esp, 0x14; 0x6568a3 53 push ebx; 0x6568a4 55 push ebp; 0x6568a5 56 push esi; 0x6568a6 57 push edi; 0x6568a7 8b7c2428 mov edi, dword ptr [esp + 0x28]; 0x6568ab 8be9 mov ebp, ecx; 0x6568ad 57 push edi
stores=1 vts=0x7eeb74 distinct_vts=1 distinct_names=1 names=.?AV?$VectorClass@VPoint2D@@@@
caller=0x6938f0-6895924 prev_ret=0x6938e6 entry=0x6938f0
raw16=538bd956578db3ec530000bf04000000
decoded8=0x6938f0 53 push ebx; 0x6938f1 8bd9 mov ebx, ecx; 0x6938f3 56 push esi; 0x6938f4 57 push edi; 0x6938f5 8db3ec530000 lea esi, [ebx + 0x53ec]; 0x6938fb bf04000000 mov edi, 4; 0x693900 6860d24000 push 0x40d260; 0x693905 81ee940f0000 sub esi, 0xf94
stores=2 vts=0x7eeb74 distinct_vts=1 distinct_names=1 names=.?AV?$VectorClass@VPoint2D@@@@
caller=0x6a4f20-6967277 prev_ret=0x6a4f10 entry=0x6a4f20
raw16=8b442404535556578bf950e810790000
decoded8=0x6a4f20 8b442404 mov eax, dword ptr [esp + 4]; 0x6a4f24 53 push ebx; 0x6a4f25 55 push ebp; 0x6a4f26 56 push esi; 0x6a4f27 57 push edi; 0x6a4f28 8bf9 mov edi, ecx; 0x6a4f2a 50 push eax; 0x6a4f2b e810790000 call 0x6ac840
stores=2 vts=0x7eeb54,0x7eeb74 distinct_vts=2 distinct_names=2 names=.?AV?$DynamicVectorClass@VPoint2D@@@@|.?AV?$VectorClass@VPoint2D@@@@
caller=0x6ac5bf-6997466 prev_ret=0x6ac5be entry=0x6ac5d0
raw16=8b44240450e8c6a2faffc20400909090
decoded8=0x6ac5d0 8b442404 mov eax, dword ptr [esp + 4]; 0x6ac5d4 50 push eax; 0x6ac5d5 e8c6a2faff call 0x6568a0; 0x6ac5da c20400 ret 4; 0x6ac5dd 90 nop; 0x6ac5de 90 nop; 0x6ac5df 90 nop; 0x6ac5e0 8b442404 mov eax, dword ptr [esp + 4]
stores=2 vts=0x7eeb54 distinct_vts=1 distinct_names=1 names=.?AV?$DynamicVectorClass@VPoint2D@@@@
caller=0x6ac7f0-6998068 prev_ret=0x6ac7e0 entry=0x6ac7f0
raw16=538bd956578db3ec530000bf04000000
decoded8=0x6ac7f0 53 push ebx; 0x6ac7f1 8bd9 mov ebx, ecx; 0x6ac7f3 56 push esi; 0x6ac7f4 57 push edi; 0x6ac7f5 8db3ec530000 lea esi, [ebx + 0x53ec]; 0x6ac7fb bf04000000 mov edi, 4; 0x6ac800 6860d24000 push 0x40d260; 0x6ac805 81ee940f0000 sub esi, 0xf94
stores=2 vts=0x7eeb74 distinct_vts=1 distinct_names=1 names=.?AV?$VectorClass@VPoint2D@@@@
caller=0x767ec0-7765738 prev_ret=0x767eb7 entry=0x767ec0
raw16=c70104717f00e9f537e6ff9090909090
decoded8=0x767ec0 c70104717f00 mov dword ptr [ecx], 0x7f7104; 0x767ec6 e9f537e6ff jmp 0x5cb6c0; 0x767ecb 90 nop; 0x767ecc 90 nop; 0x767ecd 90 nop; 0x767ece 90 nop; 0x767ecf 90 nop; 0x767ed0 a0bc878400 mov al, byte ptr [0x8487bc]
stores=1 vts=0x7ee8e8 distinct_vts=1 distinct_names=1 names=.?AVMSAnim@@
caller=0x7681e0-7769933 prev_ret=0x7681d3 entry=0x7681e0
raw16=81ecc40000005355568bf1578d4c2448
decoded8=0x7681e0 81ecc4000000 sub esp, 0xc4; 0x7681e6 53 push ebx; 0x7681e7 55 push ebp; 0x7681e8 56 push esi; 0x7681e9 8bf1 mov esi, ecx; 0x7681eb 57 push edi; 0x7681ec 8d4c2448 lea ecx, [esp + 0x48]; 0x7681f0 e82bc40400 call 0x7b4620
stores=6 vts=0x7ee8e8,0x7ee910,0x7ee960,0x7ee988,0x7eea2c distinct_vts=5 distinct_names=5 names=.?AVMSAnim@@|.?AVMSBinkAnim@@|.?AVMSOverlayAnim@@|.?AVMSPCXAnim@@|.?AVMSShapeAnim@@
caller=0x768f4e-7770515 prev_ret=0x768f4d entry=0x768f50
raw16=81ec8800000053558be956578d4c2410
decoded8=0x768f50 81ec88000000 sub esp, 0x88; 0x768f56 53 push ebx; 0x768f57 55 push ebp; 0x768f58 8be9 mov ebp, ecx; 0x768f5a 56 push esi; 0x768f5b 57 push edi; 0x768f5c 8d4c2410 lea ecx, [esp + 0x10]; 0x768f60 e8bbb60400 call 0x7b4620
stores=1 vts=0x7ee910 distinct_vts=1 distinct_names=1 names=.?AVMSShapeAnim@@
caller=0x769bd0-7773169 prev_ret=0x769bca entry=0x769bd0
raw16=568bf1c70604717f00e8e21ae6fff644
decoded8=0x769bd0 56 push esi; 0x769bd1 8bf1 mov esi, ecx; 0x769bd3 c70604717f00 mov dword ptr [esi], 0x7f7104; 0x769bd9 e8e21ae6ff call 0x5cb6c0; 0x769bde f644240801 test byte ptr [esp + 8], 1; 0x769be3 7409 je 0x769bee; 0x769be5 56 push esi; 0x769be6 e852ef0500 call 0x7c8b3d
stores=1 vts=0x7ee8e8 distinct_vts=1 distinct_names=1 names=.?AVMSAnim@@
caller=0x76c290-7784143 prev_ret=0x76c289 entry=0x76c290
raw16=81ecc4000000535556578bf1e8ff57e6
decoded8=0x76c290 81ecc4000000 sub esp, 0xc4; 0x76c296 53 push ebx; 0x76c297 55 push ebp; 0x76c298 56 push esi; 0x76c299 57 push edi; 0x76c29a 8bf1 mov esi, ecx; 0x76c29c e8ff57e6ff call 0x5d1aa0; 0x76c2a1 8d5e48 lea ebx, [esi + 0x48]
stores=4 vts=0x7ee8e8,0x7ee9d8,0x7eeaf4,0x7eebe4 distinct_vts=4 distinct_names=4 names=.?AV?$DynamicVectorClass@PAVMSSfx@@@@|.?AV?$VectorClass@PAVMSSfxEntry@@@@|.?AVMSAnim@@|.?AVMSBitPrintAnim@@
caller=0x76d4c9-7789256 prev_ret=0x76d4c8 entry=0x76d4d0
raw16=81ec3c01000053568bf133db538d8e58
decoded8=0x76d4d0 81ec3c010000 sub esp, 0x13c; 0x76d4d6 53 push ebx; 0x76d4d7 56 push esi; 0x76d4d8 8bf1 mov esi, ecx; 0x76d4da 33db xor ebx, ebx; 0x76d4dc 53 push ebx; 0x76d4dd 8d8e58040000 lea ecx, [esi + 0x458]; 0x76d4e3 e8981b0000 call 0x76f080
stores=3 vts=0x7ee910,0x7ee938 distinct_vts=2 distinct_names=2 names=.?AVMSFadeAnim@@|.?AVMSShapeAnim@@
caller=0x76ea20-7793379 prev_ret=0x76ea11 entry=0x76ea20
raw16=568bf1578b867c04000085c0744a50e8
decoded8=0x76ea20 56 push esi; 0x76ea21 8bf1 mov esi, ecx; 0x76ea23 57 push edi; 0x76ea24 8b867c040000 mov eax, dword ptr [esi + 0x47c]; 0x76ea2a 85c0 test eax, eax; 0x76ea2c 744a je 0x76ea78; 0x76ea2e 50 push eax; 0x76ea2f e84c33e6ff call 0x5d1d80
stores=2 vts=0x7ee8e8,0x7ee9d8 distinct_vts=2 distinct_names=2 names=.?AVMSAnim@@|.?AVMSBitPrintAnim@@
caller=0x76eae4-7793614 prev_ret=0x76eae3 entry=0x76eaf0
raw16=83ec10568bf1578b865c040000058c00
decoded8=0x76eaf0 83ec10 sub esp, 0x10; 0x76eaf3 56 push esi; 0x76eaf4 8bf1 mov esi, ecx; 0x76eaf6 57 push edi; 0x76eaf7 8b865c040000 mov eax, dword ptr [esi + 0x45c]; 0x76eafd 058c000000 add eax, 0x8c; 0x76eb02 8b08 mov ecx, dword ptr [eax]; 0x76eb04 894c2408 mov dword ptr [esp + 8], ecx
stores=2 vts=0x7ee8e8,0x7ee9d8 distinct_vts=2 distinct_names=2 names=.?AVMSAnim@@|.?AVMSBitPrintAnim@@
caller=0x76ecd0-7793933 prev_ret=0x76eccf entry=0x76ecd0
raw16=81ecb004000056578bf98bf28b0d70f7
decoded8=0x76ecd0 81ecb0040000 sub esp, 0x4b0; 0x76ecd6 56 push esi; 0x76ecd7 57 push edi; 0x76ecd8 8bf9 mov edi, ecx; 0x76ecda 8bf2 mov esi, edx; 0x76ecdc 8b0d70f78700 mov ecx, dword ptr [0x87f770]; 0x76ece2 e8390adeff call 0x54f720; 0x76ece7 8d4c2408 lea ecx, [esp + 8]
stores=2 vts=0x7eea54,0x7eeaf4 distinct_vts=2 distinct_names=2 names=.?AV?$DynamicVectorClass@PAVMSSfxEntry@@@@|.?AV?$VectorClass@PAVMSSfxEntry@@@@
caller=0x76ed2a-7794350 prev_ret=0x76ed29 entry=0x76ed2a
raw16=5356518d4c2420e85ad5ffff8b442464
decoded8=0x76ed2a 53 push ebx; 0x76ed2b 56 push esi; 0x76ed2c 51 push ecx; 0x76ed2d 8d4c2420 lea ecx, [esp + 0x20]; 0x76ed31 e85ad5ffff call 0x76c290; 0x76ed36 8b442464 mov eax, dword ptr [esp + 0x64]; 0x76ed3a 6a00 push 0; 0x76ed3c 8d4808 lea ecx, [eax + 8]
stores=2 vts=0x7eea54,0x7eeaf4 distinct_vts=2 distinct_names=2 names=.?AV?$DynamicVectorClass@PAVMSSfxEntry@@@@|.?AV?$VectorClass@PAVMSSfxEntry@@@@
caller=0x76efe0-7794683 prev_ret=0x76efda entry=0x76efe0
raw16=568bf1e8f8d6fffff644240801740956
decoded8=0x76efe0 56 push esi; 0x76efe1 8bf1 mov esi, ecx; 0x76efe3 e8f8d6ffff call 0x76c6e0; 0x76efe8 f644240801 test byte ptr [esp + 8], 1; 0x76efed 7409 je 0x76eff8; 0x76efef 56 push esi; 0x76eff0 e8489b0500 call 0x7c8b3d; 0x76eff5 83c404 add esp, 4
stores=1 vts=0x7eeaf4 distinct_vts=1 distinct_names=1 names=.?AV?$VectorClass@PAVMSSfxEntry@@@@
caller=0x76fb8b-7797836 prev_ret=0x76fb8a entry=0x76fb90
raw16=8b44240c83ec6c538b1055568bf1578b
decoded8=0x76fb90 8b44240c mov eax, dword ptr [esp + 0xc]; 0x76fb94 83ec6c sub esp, 0x6c; 0x76fb97 53 push ebx; 0x76fb98 8b10 mov edx, dword ptr [eax]; 0x76fb9a 55 push ebp; 0x76fb9b 56 push esi; 0x76fb9c 8bf1 mov esi, ecx; 0x76fb9e 57 push edi
stores=2 vts=0x7ee910,0x7ee960 distinct_vts=2 distinct_names=2 names=.?AVMSOverlayAnim@@|.?AVMSShapeAnim@@
caller=0x76fc4d-7798028 prev_ret=0x76fc4c entry=0x76fc50
raw16=8b44240c83ec6c538b1055568bf1578b
decoded8=0x76fc50 8b44240c mov eax, dword ptr [esp + 0xc]; 0x76fc54 83ec6c sub esp, 0x6c; 0x76fc57 53 push ebx; 0x76fc58 8b10 mov edx, dword ptr [eax]; 0x76fc5a 55 push ebp; 0x76fc5b 56 push esi; 0x76fc5c 8bf1 mov esi, ecx; 0x76fc5e 57 push edi
stores=2 vts=0x7ee910,0x7ee960 distinct_vts=2 distinct_names=2 names=.?AVMSOverlayAnim@@|.?AVMSShapeAnim@@
caller=0x77187f-7805171 prev_ret=0x77187e entry=0x771890
raw16=c70154737f00e9259ee5ff9090909090
decoded8=0x771890 c70154737f00 mov dword ptr [ecx], 0x7f7354; 0x771896 e9259ee5ff jmp 0x5cb6c0; 0x77189b 90 nop; 0x77189c 90 nop; 0x77189d 90 nop; 0x77189e 90 nop; 0x77189f 90 nop; 0x7718a0 8a442404 mov al, byte ptr [esp + 4]
stores=1 vts=0x7ee8e8 distinct_vts=1 distinct_names=1 names=.?AVMSAnim@@
caller=0x771a30-7805521 prev_ret=0x771a2c entry=0x771a30
raw16=568bf1c70654737f00e8829ce5fff644
decoded8=0x771a30 56 push esi; 0x771a31 8bf1 mov esi, ecx; 0x771a33 c70654737f00 mov dword ptr [esi], 0x7f7354; 0x771a39 e8829ce5ff call 0x5cb6c0; 0x771a3e f644240801 test byte ptr [esp + 8], 1; 0x771a43 7409 je 0x771a4e; 0x771a45 56 push esi; 0x771a46 e8f2700500 call 0x7c8b3d
stores=1 vts=0x7ee8e8 distinct_vts=1 distinct_names=1 names=.?AVMSAnim@@

## Verdict rules
CALLERLESS_VERDICT H1 if any callerless body semantic entry equals a slot target, else H2. Measured members=22.
CROSS_TYPE_VERDICT H1 if any caller body writes tables with 2 or more distinct RTTI names, else H2. Measured bodies=17.
Reproduce: python3 _r295/round16/a/evidence_a.py
