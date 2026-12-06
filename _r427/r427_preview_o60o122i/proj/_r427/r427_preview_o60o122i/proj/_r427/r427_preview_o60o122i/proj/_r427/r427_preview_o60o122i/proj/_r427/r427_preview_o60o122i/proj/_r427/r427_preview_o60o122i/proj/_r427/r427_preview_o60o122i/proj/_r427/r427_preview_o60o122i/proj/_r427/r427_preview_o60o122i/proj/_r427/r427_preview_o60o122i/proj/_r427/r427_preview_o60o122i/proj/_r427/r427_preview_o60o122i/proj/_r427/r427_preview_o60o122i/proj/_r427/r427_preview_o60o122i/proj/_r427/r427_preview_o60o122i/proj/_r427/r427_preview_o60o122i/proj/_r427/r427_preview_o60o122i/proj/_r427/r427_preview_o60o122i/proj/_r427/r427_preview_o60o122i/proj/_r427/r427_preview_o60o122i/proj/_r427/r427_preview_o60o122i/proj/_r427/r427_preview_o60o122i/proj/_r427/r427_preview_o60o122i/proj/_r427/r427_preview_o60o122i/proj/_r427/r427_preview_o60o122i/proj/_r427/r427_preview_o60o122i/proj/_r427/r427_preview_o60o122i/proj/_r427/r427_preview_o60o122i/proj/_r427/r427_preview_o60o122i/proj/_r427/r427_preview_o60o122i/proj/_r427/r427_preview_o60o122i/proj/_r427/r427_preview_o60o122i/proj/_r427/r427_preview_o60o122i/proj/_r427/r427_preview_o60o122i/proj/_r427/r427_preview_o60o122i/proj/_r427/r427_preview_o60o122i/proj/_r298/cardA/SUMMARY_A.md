R298 Card A SUMMARY - classify direct helper at 0x7ca090

=== VERDICT ===
H1: 0x7ca090 is a memcpy-like range mover.
Exact distinguishing observation: the strict body contains four rep movsd instructions at 0x7ca0c3, 0x7ca120, 0x7ca146 and 0x7ca160, all with bytes f3a5 and operands dword ptr es:[edi], dword ptr [esi]. The entry sets esi from [ebp+0xc] as source, edi from [ebp+8] as destination, and ecx from [ebp+0x10] as count; byte-copy tails also use [esi] reads, [edi] writes and esi/edi increments. The body has zero known allocator import calls, zero vtable literal stores to 0x7e195c, 0x7edfac or 0x7f108c, and zero offset 0x5518 writes. These are direct observable facts from the corpus and PE, not runtime inferences.
H2 is refuted by those zero counts; H3 is refuted by the rep movsd and explicit copy-loop pattern.

=== INPUTS AND HASHES ===
PE_SHA256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 EXPECTED 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 MATCH True
TSV_SHA256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e EXPECTED 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e MATCH True
SYM_SHA256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
RESULT_SHA256 15185adf4ec8d95167718941294c1a11f8b4b1c90096d81d7b6d4330bf4a1a77
TSV_ROWS 1392706 EXPECTED 1392706 MATCH True
TSV_UNIQUE_ADDRESSES 1392706
TSV_MALFORMED_LINES 0
IMAGE_BASE 0x400000

=== STRICT BODY TABLE (first-real-instruction convention, through first ret) ===
BODY_ROW_PRESENT_AT_TARGET True
BODY_INSN_COUNT 113
BODY_TERMINATED_BY_RET True
BODY_START 0x7ca090 BODY_END 0x7ca1ee
BODY_END NONE
ADDR | BYTES | MNEMONIC | OPERANDS | TSV_LINE | PE_MATCH
0x7ca090 | 55 | push | ebp | 1359636 | True
0x7ca091 | 8bec | mov | ebp, esp | 1359637 | True
0x7ca093 | 57 | push | edi | 1359638 | True
0x7ca094 | 56 | push | esi | 1359639 | True
0x7ca095 | 8b750c | mov | esi, dword ptr [ebp + 0xc] | 1359640 | True
0x7ca098 | 8b4d10 | mov | ecx, dword ptr [ebp + 0x10] | 1359641 | True
0x7ca09b | 8b7d08 | mov | edi, dword ptr [ebp + 8] | 1359642 | True
0x7ca09e | 8bc1 | mov | eax, ecx | 1359643 | True
0x7ca0a0 | 8bd1 | mov | edx, ecx | 1359644 | True
0x7ca0a2 | 03c6 | add | eax, esi | 1359645 | True
0x7ca0a4 | 3bfe | cmp | edi, esi | 1359646 | True
0x7ca0a6 | 7608 | jbe | 0x7ca0b0 | 1359647 | True
0x7ca0a8 | 3bf8 | cmp | edi, eax | 1359648 | True
0x7ca0aa | 0f8278010000 | jb | 0x7ca228 | 1359649 | True
0x7ca0b0 | f7c703000000 | test | edi, 3 | 1359650 | True
0x7ca0b6 | 7514 | jne | 0x7ca0cc | 1359651 | True
0x7ca0b8 | c1e902 | shr | ecx, 2 | 1359652 | True
0x7ca0bb | 83e203 | and | edx, 3 | 1359653 | True
0x7ca0be | 83f908 | cmp | ecx, 8 | 1359654 | True
0x7ca0c1 | 7229 | jb | 0x7ca0ec | 1359655 | True
0x7ca0c3 | f3a5 | rep movsd | dword ptr es:[edi], dword ptr [esi] | 1359656 | True
0x7ca0c5 | ff2495d8a17c00 | jmp | dword ptr [edx*4 + 0x7ca1d8] | 1359657 | True
0x7ca0cc | 8bc7 | mov | eax, edi | 1359658 | True
0x7ca0ce | ba03000000 | mov | edx, 3 | 1359659 | True
0x7ca0d3 | 83e904 | sub | ecx, 4 | 1359660 | True
0x7ca0d6 | 720c | jb | 0x7ca0e4 | 1359661 | True
0x7ca0d8 | 83e003 | and | eax, 3 | 1359662 | True
0x7ca0db | 03c8 | add | ecx, eax | 1359663 | True
0x7ca0dd | ff2485f0a07c00 | jmp | dword ptr [eax*4 + 0x7ca0f0] | 1359664 | True
0x7ca0e4 | ff248de8a17c00 | jmp | dword ptr [ecx*4 + 0x7ca1e8] | 1359665 | True
0x7ca0eb | 90 | nop |  | 1359666 | True
0x7ca0ec | ff248d6ca17c00 | jmp | dword ptr [ecx*4 + 0x7ca16c] | 1359667 | True
0x7ca0f3 | 90 | nop |  | 1359668 | True
0x7ca0f4 | 00a17c002ca1 | add | byte ptr [ecx - 0x5ed3ff84], ah | 1359669 | True
0x7ca0fa | 7c00 | jl | 0x7ca0fc | 1359670 | True
0x7ca0fc | 50 | push | eax | 1359671 | True
0x7ca0fd | a17c0023d1 | mov | eax, dword ptr [0xd123007c] | 1359672 | True
0x7ca102 | 8a06 | mov | al, byte ptr [esi] | 1359673 | True
0x7ca104 | 8807 | mov | byte ptr [edi], al | 1359674 | True
0x7ca106 | 8a4601 | mov | al, byte ptr [esi + 1] | 1359675 | True
0x7ca109 | 884701 | mov | byte ptr [edi + 1], al | 1359676 | True
0x7ca10c | 8a4602 | mov | al, byte ptr [esi + 2] | 1359677 | True
0x7ca10f | c1e902 | shr | ecx, 2 | 1359678 | True
0x7ca112 | 884702 | mov | byte ptr [edi + 2], al | 1359679 | True
0x7ca115 | 83c603 | add | esi, 3 | 1359680 | True
0x7ca118 | 83c703 | add | edi, 3 | 1359681 | True
0x7ca11b | 83f908 | cmp | ecx, 8 | 1359682 | True
0x7ca11e | 72cc | jb | 0x7ca0ec | 1359683 | True
0x7ca120 | f3a5 | rep movsd | dword ptr es:[edi], dword ptr [esi] | 1359684 | True
0x7ca122 | ff2495d8a17c00 | jmp | dword ptr [edx*4 + 0x7ca1d8] | 1359685 | True
0x7ca129 | 8d4900 | lea | ecx, [ecx] | 1359686 | True
0x7ca12c | 23d1 | and | edx, ecx | 1359687 | True
0x7ca12e | 8a06 | mov | al, byte ptr [esi] | 1359688 | True
0x7ca130 | 8807 | mov | byte ptr [edi], al | 1359689 | True
0x7ca132 | 8a4601 | mov | al, byte ptr [esi + 1] | 1359690 | True
0x7ca135 | c1e902 | shr | ecx, 2 | 1359691 | True
0x7ca138 | 884701 | mov | byte ptr [edi + 1], al | 1359692 | True
0x7ca13b | 83c602 | add | esi, 2 | 1359693 | True
0x7ca13e | 83c702 | add | edi, 2 | 1359694 | True
0x7ca141 | 83f908 | cmp | ecx, 8 | 1359695 | True
0x7ca144 | 72a6 | jb | 0x7ca0ec | 1359696 | True
0x7ca146 | f3a5 | rep movsd | dword ptr es:[edi], dword ptr [esi] | 1359697 | True
0x7ca148 | ff2495d8a17c00 | jmp | dword ptr [edx*4 + 0x7ca1d8] | 1359698 | True
0x7ca14f | 90 | nop |  | 1359699 | True
0x7ca150 | 23d1 | and | edx, ecx | 1359700 | True
0x7ca152 | 8a06 | mov | al, byte ptr [esi] | 1359701 | True
0x7ca154 | 8807 | mov | byte ptr [edi], al | 1359702 | True
0x7ca156 | 46 | inc | esi | 1359703 | True
0x7ca157 | c1e902 | shr | ecx, 2 | 1359704 | True
0x7ca15a | 47 | inc | edi | 1359705 | True
0x7ca15b | 83f908 | cmp | ecx, 8 | 1359706 | True
0x7ca15e | 728c | jb | 0x7ca0ec | 1359707 | True
0x7ca160 | f3a5 | rep movsd | dword ptr es:[edi], dword ptr [esi] | 1359708 | True
0x7ca162 | ff2495d8a17c00 | jmp | dword ptr [edx*4 + 0x7ca1d8] | 1359709 | True
0x7ca169 | 8d4900 | lea | ecx, [ecx] | 1359710 | True
0x7ca16c | cf | iretd |  | 1359711 | True
0x7ca16d | a17c00bca1 | mov | eax, dword ptr [0xa1bc007c] | 1359712 | True
0x7ca172 | 7c00 | jl | 0x7ca174 | 1359713 | True
0x7ca174 | b4a1 | mov | ah, 0xa1 | 1359714 | True
0x7ca176 | 7c00 | jl | 0x7ca178 | 1359715 | True
0x7ca178 | ac | lodsb | al, byte ptr [esi] | 1359716 | True
0x7ca179 | a17c00a4a1 | mov | eax, dword ptr [0xa1a4007c] | 1359717 | True
0x7ca17e | 7c00 | jl | 0x7ca180 | 1359718 | True
0x7ca180 | 9c | pushfd |  | 1359719 | True
0x7ca181 | a17c0094a1 | mov | eax, dword ptr [0xa194007c] | 1359720 | True
0x7ca186 | 7c00 | jl | 0x7ca188 | 1359721 | True
0x7ca188 | 8ca17c008b44 | mov | word ptr [ecx + 0x448b007c], fs | 1359722 | True
0x7ca18e | 8ee4 | mov | fs, esp | 1359723 | True
0x7ca190 | 89448fe4 | mov | dword ptr [edi + ecx*4 - 0x1c], eax | 1359724 | True
0x7ca194 | 8b448ee8 | mov | eax, dword ptr [esi + ecx*4 - 0x18] | 1359725 | True
0x7ca198 | 89448fe8 | mov | dword ptr [edi + ecx*4 - 0x18], eax | 1359726 | True
0x7ca19c | 8b448eec | mov | eax, dword ptr [esi + ecx*4 - 0x14] | 1359727 | True
0x7ca1a0 | 89448fec | mov | dword ptr [edi + ecx*4 - 0x14], eax | 1359728 | True
0x7ca1a4 | 8b448ef0 | mov | eax, dword ptr [esi + ecx*4 - 0x10] | 1359729 | True
0x7ca1a8 | 89448ff0 | mov | dword ptr [edi + ecx*4 - 0x10], eax | 1359730 | True
0x7ca1ac | 8b448ef4 | mov | eax, dword ptr [esi + ecx*4 - 0xc] | 1359731 | True
0x7ca1b0 | 89448ff4 | mov | dword ptr [edi + ecx*4 - 0xc], eax | 1359732 | True
0x7ca1b4 | 8b448ef8 | mov | eax, dword ptr [esi + ecx*4 - 8] | 1359733 | True
0x7ca1b8 | 89448ff8 | mov | dword ptr [edi + ecx*4 - 8], eax | 1359734 | True
0x7ca1bc | 8b448efc | mov | eax, dword ptr [esi + ecx*4 - 4] | 1359735 | True
0x7ca1c0 | 89448ffc | mov | dword ptr [edi + ecx*4 - 4], eax | 1359736 | True
0x7ca1c4 | 8d048d00000000 | lea | eax, [ecx*4] | 1359737 | True
0x7ca1cb | 03f0 | add | esi, eax | 1359738 | True
0x7ca1cd | 03f8 | add | edi, eax | 1359739 | True
0x7ca1cf | ff2495d8a17c00 | jmp | dword ptr [edx*4 + 0x7ca1d8] | 1359740 | True
0x7ca1d6 | 8bff | mov | edi, edi | 1359741 | True
0x7ca1d8 | e8a17c00f0 | call | 0xf07d1e7e | 1359742 | True
0x7ca1dd | a17c00fca1 | mov | eax, dword ptr [0xa1fc007c] | 1359743 | True
0x7ca1e2 | 7c00 | jl | 0x7ca1e4 | 1359744 | True
0x7ca1e4 | 10a27c008b45 | adc | byte ptr [edx + 0x458b007c], ah | 1359745 | True
0x7ca1ea | 085e5f | or | byte ptr [esi + 0x5f], bl | 1359746 | True
0x7ca1ed | c9 | leave |  | 1359747 | True
0x7ca1ee | c3 | ret |  | 1359748 | True

=== PATTERN COUNTS IN STRICT BODY ===
EXPLICIT_COPY_LOOP_PRESENT True
KNOWN_ALLOCATOR_IMPORT_CALLS_IN_BODY 0

=== KEY OBSERVATION ROWS ===
OBSERVATION rep_movsd_addresses 0x7ca0c3,0x7ca120,0x7ca146,0x7ca160
OBSERVATION rep_movsd_bytes f3a5,f3a5,f3a5,f3a5
OBSERVATION rep_movsd_operands dword ptr es:[edi], dword ptr [esi],dword ptr es:[edi], dword ptr [esi],dword ptr es:[edi], dword ptr [esi],dword ptr es:[edi], dword ptr [esi]
OBSERVATION arg_setup

=== REP MOVSD ROWS ===
REP_MOVSD_ITEM 0x7ca0c3	f3a5	rep movsd	dword ptr es:[edi], dword ptr [esi]
REP_MOVSD_ITEM 0x7ca120	f3a5	rep movsd	dword ptr es:[edi], dword ptr [esi]
REP_MOVSD_ITEM 0x7ca146	f3a5	rep movsd	dword ptr es:[edi], dword ptr [esi]
REP_MOVSD_ITEM 0x7ca160	f3a5	rep movsd	dword ptr es:[edi], dword ptr [esi]

=== JUMP-TABLE REFERENCE ROWS ===
JUMP_TABLE_REF 0x7ca0c5	ff2495d8a17c00	jmp	dword ptr [edx*4 + 0x7ca1d8]
JUMP_TABLE_REF 0x7ca0dd	ff2485f0a07c00	jmp	dword ptr [eax*4 + 0x7ca0f0]
JUMP_TABLE_REF 0x7ca0e4	ff248de8a17c00	jmp	dword ptr [ecx*4 + 0x7ca1e8]
JUMP_TABLE_REF 0x7ca0ec	ff248d6ca17c00	jmp	dword ptr [ecx*4 + 0x7ca16c]
JUMP_TABLE_REF 0x7ca122	ff2495d8a17c00	jmp	dword ptr [edx*4 + 0x7ca1d8]
JUMP_TABLE_REF 0x7ca148	ff2495d8a17c00	jmp	dword ptr [edx*4 + 0x7ca1d8]
JUMP_TABLE_REF 0x7ca162	ff2495d8a17c00	jmp	dword ptr [edx*4 + 0x7ca1d8]
JUMP_TABLE_REF 0x7ca1cf	ff2495d8a17c00	jmp	dword ptr [edx*4 + 0x7ca1d8]
NOTE bytes e8a17c00f0 at 0x7ca1d8 lie inside the dword jump-table block named by jmp dword ptr [edx*4 + 0x7ca1d8]

=== IN-EDGES ===
EXACT_E8_EDGES_TO_0x7ca090 count=188 unique_sources=188
FAKE_EXACT_E8_EDGES_TO_0x7ca091 count=0
INDIRECT_CALL_IN_EDGES_NAMING_0x7ca090 count=0
E8_CALL_AT_0x7cfad6 count=0
Every listed source has a corpus row and a 32-byte PE anchor in result.txt; all 188 edge sources are listed below.
ADDR | BYTES | MNEMONIC | OPERANDS | TSV_LINE | SOURCE_ROW_PRESENT
0x42de3e | e84dc23900 | call | 0x7ca090 | 67498 | True
0x42df02 | e889c13900 | call | 0x7ca090 | 67572 | True
0x42e006 | e885c03900 | call | 0x7ca090 | 67679 | True
0x432175 | e8167f3900 | call | 0x7ca090 | 74297 | True
0x4323b9 | e8d27c3900 | call | 0x7ca090 | 74524 | True
0x4380f0 | e89b1f3900 | call | 0x7ca090 | 83233 | True
0x43819f | e8ec1e3900 | call | 0x7ca090 | 83298 | True
0x438269 | e8221e3900 | call | 0x7ca090 | 83389 | True
0x4382cd | e8be1d3900 | call | 0x7ca090 | 83429 | True
0x473b55 | e836653500 | call | 0x7ca090 | 161879 | True
0x4a27bc | e8cf783200 | call | 0x7ca090 | 231307 | True
0x4a2bf0 | e89b743200 | call | 0x7ca090 | 231762 | True
0x4a2d61 | e82a733200 | call | 0x7ca090 | 231907 | True
0x4a2ddc | e8af723200 | call | 0x7ca090 | 231946 | True
0x4a3ad9 | e8b2653200 | call | 0x7ca090 | 233310 | True
0x4a4798 | e8f3583200 | call | 0x7ca090 | 234489 | True
0x4b6e60 | e82b323100 | call | 0x7ca090 | 260405 | True
0x4b6f4f | e83c313100 | call | 0x7ca090 | 260473 | True
0x4fe1f0 | e89bbe2c00 | call | 0x7ca090 | 364042 | True
0x4fe377 | e814bd2c00 | call | 0x7ca090 | 364170 | True
0x4fe919 | e872b72c00 | call | 0x7ca090 | 364651 | True
0x505073 | e818502c00 | call | 0x7ca090 | 373550 | True
0x505b05 | e886452c00 | call | 0x7ca090 | 374427 | True
0x505d6d | e81e432c00 | call | 0x7ca090 | 374631 | True
0x50aaab | e8e0f52b00 | call | 0x7ca090 | 380702 | True
0x50ad8e | e8fdf22b00 | call | 0x7ca090 | 380929 | True
0x50c51c | e86fdb2b00 | call | 0x7ca090 | 382955 | True
0x50c5c6 | e8c5da2b00 | call | 0x7ca090 | 383019 | True
0x50c6ac | e8dfd92b00 | call | 0x7ca090 | 383098 | True
0x50c755 | e836d92b00 | call | 0x7ca090 | 383162 | True
0x50ebd7 | e8b4b42b00 | call | 0x7ca090 | 386671 | True
0x51ae12 | e879f22a00 | call | 0x7ca090 | 404678 | True
0x52bbee | e89de42900 | call | 0x7ca090 | 429022 | True
0x52bc60 | e82be42900 | call | 0x7ca090 | 429056 | True
0x52bd08 | e883e32900 | call | 0x7ca090 | 429100 | True
0x52be7b | e810e22900 | call | 0x7ca090 | 429198 | True
0x52bf34 | e857e12900 | call | 0x7ca090 | 429251 | True
0x52bfe8 | e8a3e02900 | call | 0x7ca090 | 429304 | True
0x52c09c | e8efdf2900 | call | 0x7ca090 | 429357 | True
0x52c150 | e83bdf2900 | call | 0x7ca090 | 429410 | True
0x52ce88 | e803d22900 | call | 0x7ca090 | 430339 | True
0x52cfbe | e8cdd02900 | call | 0x7ca090 | 430438 | True
0x5520fe | e88d7f2700 | call | 0x7ca090 | 482103 | True
0x552123 | e8687f2700 | call | 0x7ca090 | 482118 | True
0x552156 | e8357f2700 | call | 0x7ca090 | 482136 | True
0x5521da | e8b17e2700 | call | 0x7ca090 | 482185 | True
0x5522a2 | e8e97d2700 | call | 0x7ca090 | 482258 | True
0x5524fa | e8917b2700 | call | 0x7ca090 | 482504 | True
0x5525ba | e8d17a2700 | call | 0x7ca090 | 482572 | True
0x558513 | e8781b2700 | call | 0x7ca090 | 491630 | True
0x55c3ae | e8dddc2600 | call | 0x7ca090 | 497669 | True
0x55c3d3 | e8b8dc2600 | call | 0x7ca090 | 497684 | True
0x55c406 | e885dc2600 | call | 0x7ca090 | 497702 | True
0x55c49e | e8eddb2600 | call | 0x7ca090 | 497756 | True
0x55c5b6 | e8d5da2600 | call | 0x7ca090 | 497851 | True
0x55c832 | e859d82600 | call | 0x7ca090 | 498110 | True
0x55c937 | e854d72600 | call | 0x7ca090 | 498196 | True
0x5b3d5b | e830632100 | call | 0x7ca090 | 611103 | True
0x5d1cf7 | e894831f00 | call | 0x7ca090 | 656581 | True
0x5d4bdc | e8af541f00 | call | 0x7ca090 | 661341 | True
0x5d7b3c | e84f251f00 | call | 0x7ca090 | 665878 | True
0x5d7bff | e88c241f00 | call | 0x7ca090 | 665934 | True
0x5f1cdb | e8b0831d00 | call | 0x7ca090 | 701323 | True
0x5f1d0d | e87e831d00 | call | 0x7ca090 | 701344 | True
0x5f1d46 | e845831d00 | call | 0x7ca090 | 701368 | True
0x5f1d95 | e8f6821d00 | call | 0x7ca090 | 701399 | True
0x5f1dcc | e8bf821d00 | call | 0x7ca090 | 701423 | True
0x5f1e2a | e861821d00 | call | 0x7ca090 | 701459 | True
0x5f1e74 | e817821d00 | call | 0x7ca090 | 701491 | True
0x5f468c | e8ff591d00 | call | 0x7ca090 | 705232 | True
0x6114ad | e8de8b1b00 | call | 0x7ca090 | 742441 | True
0x6115b0 | e8db8a1b00 | call | 0x7ca090 | 742518 | True
0x611731 | e85a891b00 | call | 0x7ca090 | 742634 | True
0x619c53 | e838041b00 | call | 0x7ca090 | 752998 | True
0x619d20 | e86b031b00 | call | 0x7ca090 | 753070 | True
0x619e32 | e859021b00 | call | 0x7ca090 | 753164 | True
0x61adf4 | e897f21a00 | call | 0x7ca090 | 754474 | True
0x61b0a0 | e8ebef1a00 | call | 0x7ca090 | 754695 | True
0x61b6e4 | e8a7e91a00 | call | 0x7ca090 | 755190 | True
0x61b7de | e8ade81a00 | call | 0x7ca090 | 755276 | True
0x61b9d3 | e8b8e61a00 | call | 0x7ca090 | 755429 | True
0x6225a4 | e8e77a1a00 | call | 0x7ca090 | 763898 | True
0x622783 | e808791a00 | call | 0x7ca090 | 764087 | True
0x625713 | e878491a00 | call | 0x7ca090 | 768860 | True
0x6327a3 | e8e8781900 | call | 0x7ca090 | 787598 | True
0x632804 | e887781900 | call | 0x7ca090 | 787627 | True
0x6328f0 | e89b771900 | call | 0x7ca090 | 787701 | True
0x632957 | e834771900 | call | 0x7ca090 | 787730 | True
0x632e97 | e8f4711900 | call | 0x7ca090 | 788251 | True
0x633297 | e8f46d1900 | call | 0x7ca090 | 788660 | True
0x6556b1 | e8da491700 | call | 0x7ca090 | 836506 | True
0x65c3f1 | e89adc1600 | call | 0x7ca090 | 846802 | True
0x65c504 | e887db1600 | call | 0x7ca090 | 846934 | True
0x66182d | e85e881600 | call | 0x7ca090 | 855027 | True
0x661915 | e876871600 | call | 0x7ca090 | 855099 | True
0x661a25 | e866861600 | call | 0x7ca090 | 855187 | True
0x661b25 | e866851600 | call | 0x7ca090 | 855265 | True
0x661beb | e8a0841600 | call | 0x7ca090 | 855330 | True
0x6aa9c6 | e8c5f61100 | call | 0x7ca090 | 952157 | True
0x6c6cb0 | e8db331000 | call | 0x7ca090 | 996496 | True
0x6c6d45 | e846331000 | call | 0x7ca090 | 996554 | True
0x6c6e6e | e81d321000 | call | 0x7ca090 | 996660 | True
0x6c8747 | e844191000 | call | 0x7ca090 | 998598 | True
0x741f86 | e805810800 | call | 0x7ca090 | 1167685 | True
0x74236d | e81e7d0800 | call | 0x7ca090 | 1167989 | True
0x774ed5 | e8b6510500 | call | 0x7ca090 | 1240771 | True
0x776068 | e823400500 | call | 0x7ca090 | 1242458 | True
0x77f0ea | e8a1af0400 | call | 0x7ca090 | 1255327 | True
0x77f4b8 | e8d3ab0400 | call | 0x7ca090 | 1255656 | True
0x77f6a6 | e8e5a90400 | call | 0x7ca090 | 1255830 | True
0x77f89e | e8eda70400 | call | 0x7ca090 | 1256011 | True
0x77fd6b | e820a30400 | call | 0x7ca090 | 1256383 | True
0x781f18 | e873810400 | call | 0x7ca090 | 1259118 | True
0x782174 | e8177f0400 | call | 0x7ca090 | 1259320 | True
0x7822dc | e8af7d0400 | call | 0x7ca090 | 1259433 | True
0x782b57 | e834750400 | call | 0x7ca090 | 1260095 | True
0x78349c | e8ef6b0400 | call | 0x7ca090 | 1260913 | True
0x7839f7 | e894660400 | call | 0x7ca090 | 1261430 | True
0x785bd1 | e8ba440400 | call | 0x7ca090 | 1263937 | True
0x785c90 | e8fb430400 | call | 0x7ca090 | 1263997 | True
0x78b7a9 | e8e2e80300 | call | 0x7ca090 | 1271200 | True
0x78ca82 | e809d60300 | call | 0x7ca090 | 1272711 | True
0x78cb9c | e8efd40300 | call | 0x7ca090 | 1272800 | True
0x78cd2c | e85fd30300 | call | 0x7ca090 | 1272917 | True
0x78ce0f | e87cd20300 | call | 0x7ca090 | 1272984 | True
0x797fd0 | e8bb200300 | call | 0x7ca090 | 1287630 | True
0x798058 | e833200300 | call | 0x7ca090 | 1287670 | True
0x7980e0 | e8ab1f0300 | call | 0x7ca090 | 1287710 | True
0x79c442 | e849dc0200 | call | 0x7ca090 | 1293446 | True
0x79c6c5 | e8c6d90200 | call | 0x7ca090 | 1293664 | True
0x79c74c | e83fd90200 | call | 0x7ca090 | 1293704 | True
0x79c7d3 | e8b8d80200 | call | 0x7ca090 | 1293744 | True
0x79c98f | e8fcd60200 | call | 0x7ca090 | 1293889 | True
0x79ca16 | e875d60200 | call | 0x7ca090 | 1293929 | True
0x79ca9d | e8eed50200 | call | 0x7ca090 | 1293969 | True
0x79cc5c | e82fd40200 | call | 0x7ca090 | 1294113 | True
0x79cf9c | e8efd00200 | call | 0x7ca090 | 1294377 | True
0x79d078 | e813d00200 | call | 0x7ca090 | 1294440 | True
0x79d1b1 | e8dace0200 | call | 0x7ca090 | 1294550 | True
0x79d484 | e807cc0200 | call | 0x7ca090 | 1294778 | True
0x79e1d1 | e8babe0200 | call | 0x7ca090 | 1295838 | True
0x79e258 | e833be0200 | call | 0x7ca090 | 1295878 | True
0x79e2df | e8acbd0200 | call | 0x7ca090 | 1295918 | True
0x7a0620 | e86b9a0200 | call | 0x7ca090 | 1298697 | True
0x7a12d2 | e8b98d0200 | call | 0x7ca090 | 1299711 | True
0x7a1401 | e88a8c0200 | call | 0x7ca090 | 1299800 | True
0x7a2c46 | e845740200 | call | 0x7ca090 | 1301791 | True
0x7a2ccd | e8be730200 | call | 0x7ca090 | 1301831 | True
0x7a2d54 | e837730200 | call | 0x7ca090 | 1301871 | True
0x7a3972 | e819670200 | call | 0x7ca090 | 1302815 | True
0x7a4386 | e8055d0200 | call | 0x7ca090 | 1303637 | True
0x7a44c2 | e8c95b0200 | call | 0x7ca090 | 1303737 | True
0x7a5061 | e82a500200 | call | 0x7ca090 | 1304666 | True
0x7a5a43 | e848460200 | call | 0x7ca090 | 1305466 | True
0x7a5b22 | e869450200 | call | 0x7ca090 | 1305548 | True
0x7a650a | e8813b0200 | call | 0x7ca090 | 1306306 | True
0x7a6901 | e88a370200 | call | 0x7ca090 | 1306601 | True
0x7a69db | e8b0360200 | call | 0x7ca090 | 1306661 | True
0x7a6acd | e8be350200 | call | 0x7ca090 | 1306731 | True
0x7aa174 | e817ff0100 | call | 0x7ca090 | 1311007 | True
0x7aabeb | e8a0f40100 | call | 0x7ca090 | 1311810 | True
0x7aad08 | e883f30100 | call | 0x7ca090 | 1311897 | True
0x7ab51b | e870eb0100 | call | 0x7ca090 | 1312596 | True
0x7ac305 | e886dd0100 | call | 0x7ca090 | 1313699 | True
0x7acb53 | e838d50100 | call | 0x7ca090 | 1314617 | True
0x7acdb0 | e8dbd20100 | call | 0x7ca090 | 1314884 | True
0x7ad8f2 | e899c70100 | call | 0x7ca090 | 1316075 | True
0x7adc33 | e858c40100 | call | 0x7ca090 | 1316447 | True
0x7ae703 | e888b90100 | call | 0x7ca090 | 1317601 | True
0x7aee0f | e87cb20100 | call | 0x7ca090 | 1318359 | True
0x7b0ac3 | e8c8950100 | call | 0x7ca090 | 1320998 | True
0x7b513b | e8504f0100 | call | 0x7ca090 | 1328136 | True
0x7b55ff | e88c4a0100 | call | 0x7ca090 | 1328736 | True
0x7b5617 | e8744a0100 | call | 0x7ca090 | 1328747 | True
0x7b6e6a | e821320100 | call | 0x7ca090 | 1331533 | True
0x7b72c5 | e8c62d0100 | call | 0x7ca090 | 1332054 | True
0x7b72d5 | e8b62d0100 | call | 0x7ca090 | 1332061 | True
0x7ba400 | e88bfc0000 | call | 0x7ca090 | 1336866 | True
0x7ba510 | e87bfb0000 | call | 0x7ca090 | 1337001 | True
0x7bc78f | e8fcd80000 | call | 0x7ca090 | 1340456 | True
0x7bc7df | e8acd80000 | call | 0x7ca090 | 1340500 | True
0x7bc832 | e859d80000 | call | 0x7ca090 | 1340543 | True
0x7bc882 | e809d80000 | call | 0x7ca090 | 1340583 | True
0x7cef43 | e848b1ffff | call | 0x7ca090 | 1367318 | True
0x7cfad6 | e8b5a5ffff | call | 0x7ca090 | 1368348 | True
0x7d0379 | e8129dffff | call | 0x7ca090 | 1369086 | True
0x7d7db3 | e8d822ffff | call | 0x7ca090 | 1380284 | True
0x7da295 | e8f6fdfeff | call | 0x7ca090 | 1383637 | True

=== SOURCE BODY CONTROLS ===
SOURCE_FUNCTION_ENTRY_DEFINITION address is a destination of at least one exact decoded E8 call in the same corpus
SOURCE_IS_FUNCTION_ENTRY True count 0
SOURCE_IS_FUNCTION_ENTRY False count 188
SOURCE_BODY start count 0
SOURCE_BODY NO_ROWS_AT_SOURCE count 0
Because none of the 188 source addresses is itself an exact E8 function entry, no source ret-bounded body was emitted. The stated condition was applied to each source; no missing source-row condition occurred.

=== PE ANCHORS AND CONTROLS ===
PE_WINDOW va=0x7ca090 n=64 section=.text file_offset=0x3ca090 bytes=558bec57568b750c8b4d108b7d088bc18bd103c63bfe76083bf80f8278010000f7c7030000007514c1e90283e20383f9087229f3a5ff2495d8a17c008bc7ba03
PE_WINDOW va=0x7ca090 n=16 section=.text file_offset=0x3ca090 bytes=558bec57568b750c8b4d108b7d088bc1
PE_WINDOW va=0x7cfad6 n=16 section=.text file_offset=0x3cfad6 bytes=e8b5a5ffff8b450883c40cff0d948bb7
POS_CONTROL_ROW_AT_0x7ca090 True
POS_CONTROL_E8_AT_0x7cfad6 True bytes=e8b5a5ffff decoded_dest=0x7ca090 equals_target=True
NEG_CONTROL_FAKE_0x7ca091_E8_IN_EDGES 0
NEG_CONTROL_VTABLE_IMMEDIATE_STORES_IN_STRICT_BODY 0
NEG_CONTROL_ALLOCATOR_IMPORT_CALLS_IN_STRICT_BODY 0
NEG_CONTROL_OFFSET_5518_WRITES_IN_STRICT_BODY 0

=== FILE AND TURN ACCOUNTING ===
Generated files: evidence.py, result.txt, SUMMARY_A.md under _r298/cardA.
Requested turn budget: 80. Actual assistant turns at summary delivery: 21 (session count, not derived from result.txt).
No gamemd.exe launch, no whole-.text Capstone detail disassembly, no writes outside the assigned cardA file set.

