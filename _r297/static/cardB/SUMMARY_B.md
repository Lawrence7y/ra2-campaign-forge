# R297 Static Card B - Summary

**Verdict: H1**

Decision rule: H1 iff all four vtables have canonical PE RTTI chains plus seven-slot JSON match, each of the four has at least one exact operand hit in TSV, and all four plus-one fake tokens have zero hits. Otherwise H2.

- canonical_vtables=4/4
- four-vtable TSV hit counts={'007E5BC4': 13, '007E5BE4': 2, '007E5C04': 7, '007E5C24': 6}
- fake-control TSV hit counts={'007E5BC5': 0, '007E5BE5': 0, '007E5C05': 0, '007E5C25': 0}
- scope: decoded static evidence only (no runtime identity, heap state, allocation success, dispatch inference)

## Canonical RTTI table, full four-vtable TSV census, controls and hashes

The complete emitted evidence follows verbatim from result.txt (sha256 8e5361e051468ab3c523743fdac2a7138991e2a567f657d49727c3f99aa9fb63).

R297 STATIC CARD B - vtable sequence and RTTI chain independence for 0x7e5be4
SCOPE: decoded static evidence only; no runtime identity, heap state, allocation success or dynamic dispatch inference

=== 1. INPUT HASHES AND COUNTS ===
FILE tsv path=/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e bytes=41996367 expected=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e match=True
FILE pe path=/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 bytes=4825360 expected=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 match=True
FILE json path=/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json sha256=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 bytes=531890 expected=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 match=True
TSV rows(LF)=1392706 expected=1392706 match=True
JSON classes=988 expected=988 match=True image_base=00400000

=== 2. FOUR JSON RECORDS (FULL, EXACT) ===
JSON REC {"bases": ["?$DynamicVectorClass@PAD", "?$VectorClass@PAD"], "col_va": "007FF560", "kind": "V", "name": "?$DynamicVectorClass@PAD", "type_descriptor_va": "0081F260", "vfunc_count": 7, "vfuncs": ["0049EE10", "0049EA30", "0049EA70", "0049E950", "0049EB20", "0049E980", "0049E9A0"], "vtable_va": "007E5BC4"}
JSON REC {"bases": ["?$DynamicVectorClass@PAV?$DynamicVectorClass@PAD@@", "?$VectorClass@PAV?$DynamicVectorClass@PAD@@"], "col_va": "007FF5C8", "kind": "V", "name": "?$DynamicVectorClass@PAV?$DynamicVectorClass@PAD@@", "type_descriptor_va": "0081F2C8", "vfunc_count": 7, "vfuncs": ["0049F040", "0049EB50", "0049ED30", "0049E9B0", "0049EDE0", "0049E9E0", "0049EA00"], "vtable_va": "007E5BE4"}
JSON REC {"bases": ["?$VectorClass@PAV?$DynamicVectorClass@PAD@@"], "col_va": "007FF5F8", "kind": "V", "name": "?$VectorClass@PAV?$DynamicVectorClass@PAD@@", "type_descriptor_va": "0081F288", "vfunc_count": 7, "vfuncs": ["0049EFF0", "0049EB50", "0049EB90", "0049EC40", "0049EC70", "0049ECB0", "0049EA00"], "vtable_va": "007E5C04"}
JSON REC {"bases": ["?$VectorClass@PAD"], "col_va": "007FF628", "kind": "V", "name": "?$VectorClass@PAD", "type_descriptor_va": "0081F240", "vfunc_count": 7, "vfuncs": ["0049EFA0", "0049EA30", "0049EE60", "0049EF10", "0049EF40", "0049EF80", "0049E9A0"], "vtable_va": "007E5C24"}

=== 3. BOUNDED PE RTTI/VTABLE REPRODUCTION ===
PE ImageBase=0x00400000
VT 007E5BC4 name=?$DynamicVectorClass@PAD col=007FF560 td=0081F260
  COL bytes=00000000000000000000000060f28100 le32=['00000000', '00000000', '00000000', '0081F260'] sig_zero_dword0_1_2=True td_ptr=0081F260 td_ptr_eq_json=True
  TD bytes0_64=94957f00000000002e3f41563f2444796e616d6963566563746f72436c617373405041444040000094957f00000000002e3f41563f24566563746f72436c6173 inline_name_off8=".?AV?$DynamicVectorClass@PAD@@" expected_name_hint=?$DynamicVectorClass@PAD
  VT bytes=10ee490030ea490070ea490050e9490020eb490080e94900a0e94900 slots=['0049EE10', '0049EA30', '0049EA70', '0049E950', '0049EB20', '0049E980', '0049E9A0'] json_vfuncs=['0049EE10', '0049EA30', '0049EA70', '0049E950', '0049EB20', '0049E980', '0049E9A0'] slots_match=True
  CANONICAL=True
  CTRL plus1: col@007FF561=000000000000000000000060f2810050 td@0081F261=957f00000000002e3f41563f2444796e vt@007E5BC5=ee490030ea490070ea490050e9490020 diff_col=True diff_td=True diff_vt=True
VT 007E5BE4 name=?$DynamicVectorClass@PAV?$DynamicVectorClass@PAD@@ col=007FF5C8 td=0081F2C8
  COL bytes=000000000000000000000000c8f28100 le32=['00000000', '00000000', '00000000', '0081F2C8'] sig_zero_dword0_1_2=True td_ptr=0081F2C8 td_ptr_eq_json=True
  TD bytes0_64=94957f00000000002e3f41563f2444796e616d6963566563746f72436c617373405041563f2444796e616d6963566563746f72436c6173734050414440404040 inline_name_off8=".?AV?$DynamicVectorClass@PAV?$DynamicVectorClass@PAD@@@@" expected_name_hint=?$DynamicVectorClass@PAV?$DynamicVectorClass@PAD@@
  VT bytes=40f0490050eb490030ed4900b0e94900e0ed4900e0e9490000ea4900 slots=['0049F040', '0049EB50', '0049ED30', '0049E9B0', '0049EDE0', '0049E9E0', '0049EA00'] json_vfuncs=['0049F040', '0049EB50', '0049ED30', '0049E9B0', '0049EDE0', '0049E9E0', '0049EA00'] slots_match=True
  CANONICAL=True
  CTRL plus1: col@007FF5C9=0000000000000000000000c8f28100b8 td@0081F2C9=957f00000000002e3f41563f2444796e vt@007E5BE5=f0490050eb490030ed4900b0e94900e0 diff_col=True diff_td=True diff_vt=True
VT 007E5C04 name=?$VectorClass@PAV?$DynamicVectorClass@PAD@@ col=007FF5F8 td=0081F288
  COL bytes=00000000000000000000000088f28100 le32=['00000000', '00000000', '00000000', '0081F288'] sig_zero_dword0_1_2=True td_ptr=0081F288 td_ptr_eq_json=True
  TD bytes0_64=94957f00000000002e3f41563f24566563746f72436c617373405041563f2444796e616d6963566563746f72436c617373405041444040404000000000000000 inline_name_off8=".?AV?$VectorClass@PAV?$DynamicVectorClass@PAD@@@@" expected_name_hint=?$VectorClass@PAV?$DynamicVectorClass@PAD@@
  VT bytes=f0ef490050eb490090eb490040ec490070ec4900b0ec490000ea4900 slots=['0049EFF0', '0049EB50', '0049EB90', '0049EC40', '0049EC70', '0049ECB0', '0049EA00'] json_vfuncs=['0049EFF0', '0049EB50', '0049EB90', '0049EC40', '0049EC70', '0049ECB0', '0049EA00'] slots_match=True
  CANONICAL=True
  CTRL plus1: col@007FF5F9=000000000000000000000088f28100e8 td@0081F289=957f00000000002e3f41563f24566563 vt@007E5C05=ef490050eb490090eb490040ec490070 diff_col=True diff_td=True diff_vt=True
VT 007E5C24 name=?$VectorClass@PAD col=007FF628 td=0081F240
  COL bytes=00000000000000000000000040f28100 le32=['00000000', '00000000', '00000000', '0081F240'] sig_zero_dword0_1_2=True td_ptr=0081F240 td_ptr_eq_json=True
  TD bytes0_64=94957f00000000002e3f41563f24566563746f72436c6173734050414440400094957f00000000002e3f41563f2444796e616d6963566563746f72436c617373 inline_name_off8=".?AV?$VectorClass@PAD@@" expected_name_hint=?$VectorClass@PAD
  VT bytes=a0ef490030ea490060ee490010ef490040ef490080ef4900a0e94900 slots=['0049EFA0', '0049EA30', '0049EE60', '0049EF10', '0049EF40', '0049EF80', '0049E9A0'] json_vfuncs=['0049EFA0', '0049EA30', '0049EE60', '0049EF10', '0049EF40', '0049EF80', '0049E9A0'] slots_match=True
  CANONICAL=True
  CTRL plus1: col@007FF629=000000000000000000000040f2810018 td@0081F241=957f00000000002e3f41563f24566563 vt@007E5C25=ef490030ea490060ee490010ef490040 diff_col=True diff_td=True diff_vt=True
CANONICAL_SUMMARY canonical_count=4/4 all_canonical=True

=== 4. WHOLE-TSV ONE-PASS CENSUS (EXACT OPERAND SUBSTRINGS) ===
TSV rows_parsed=1392706
CENSUS VTABLE 0x7e5bc4 hits=13
CENSUS VTABLE 0x7e5be4 hits=2
CENSUS VTABLE 0x7e5c04 hits=7
CENSUS VTABLE 0x7e5c24 hits=6
CENSUS FAKE 0x7e5bc5 hits=0
CENSUS FAKE 0x7e5be5 hits=0
CENSUS FAKE 0x7e5c05 hits=0
CENSUS FAKE 0x7e5c25 hits=0

=== 5. FULL TSV HIT LINES (FOUR VTables) ===
--- hits for 0x7e5bc4 ---
  line=223612 addr=0x49df1d bytes=c706c45b7e00 mnemonic=mov operands=dword ptr [esi], 0x7e5bc4 class=IMM_STORE
  line=223801 addr=0x49e134 bytes=c706c45b7e00 mnemonic=mov operands=dword ptr [esi], 0x7e5bc4 class=IMM_STORE
  line=592108 addr=0x5a65ba bytes=c7442468c45b7e00 mnemonic=mov operands=dword ptr [esp + 0x68], 0x7e5bc4 class=IMM_STORE
  line=594501 addr=0x5a8376 bytes=c7442424c45b7e00 mnemonic=mov operands=dword ptr [esp + 0x24], 0x7e5bc4 class=IMM_STORE
  line=770366 addr=0x626423 bytes=c706c45b7e00 mnemonic=mov operands=dword ptr [esi], 0x7e5bc4 class=IMM_STORE
  line=770761 addr=0x6267f8 bytes=c706c45b7e00 mnemonic=mov operands=dword ptr [esi], 0x7e5bc4 class=IMM_STORE
  line=770934 addr=0x6269e4 bytes=c706c45b7e00 mnemonic=mov operands=dword ptr [esi], 0x7e5bc4 class=IMM_STORE
  line=771032 addr=0x626b06 bytes=c706c45b7e00 mnemonic=mov operands=dword ptr [esi], 0x7e5bc4 class=IMM_STORE
  line=771181 addr=0x626caa bytes=c706c45b7e00 mnemonic=mov operands=dword ptr [esi], 0x7e5bc4 class=IMM_STORE
  line=771296 addr=0x626de6 bytes=c706c45b7e00 mnemonic=mov operands=dword ptr [esi], 0x7e5bc4 class=IMM_STORE
  line=771525 addr=0x62706d bytes=c700c45b7e00 mnemonic=mov operands=dword ptr [eax], 0x7e5bc4 class=IMM_STORE
  line=771635 addr=0x62719f bytes=c700c45b7e00 mnemonic=mov operands=dword ptr [eax], 0x7e5bc4 class=IMM_STORE
  line=925969 addr=0x697355 bytes=c78514290000c45b7e00 mnemonic=mov operands=dword ptr [ebp + 0x2914], 0x7e5bc4 class=IMM_STORE
--- hits for 0x7e5be4 ---
  line=223358 addr=0x49dbca bytes=c706e45b7e00 mnemonic=mov operands=dword ptr [esi], 0x7e5be4 class=IMM_STORE
  line=225037 addr=0x49ed13 bytes=c706e45b7e00 mnemonic=mov operands=dword ptr [esi], 0x7e5be4 class=IMM_STORE
--- hits for 0x7e5c04 ---
  line=224309 addr=0x49e6a5 bytes=bb045c7e00 mnemonic=mov operands=ebx, 0x7e5c04 class=READ_OR_OTHER
  line=224449 addr=0x49e7ef bytes=bf045c7e00 mnemonic=mov operands=edi, 0x7e5c04 class=READ_OR_OTHER
  line=224501 addr=0x49e87f bytes=bf045c7e00 mnemonic=mov operands=edi, 0x7e5c04 class=READ_OR_OTHER
  line=225024 addr=0x49eceb bytes=c706045c7e00 mnemonic=mov operands=dword ptr [esi], 0x7e5c04 class=IMM_STORE
  line=225364 addr=0x49eff6 bytes=c706045c7e00 mnemonic=mov operands=dword ptr [esi], 0x7e5c04 class=IMM_STORE
  line=225395 addr=0x49f046 bytes=c706045c7e00 mnemonic=mov operands=dword ptr [esi], 0x7e5c04 class=IMM_STORE
  line=225432 addr=0x49f0a8 bytes=c706045c7e00 mnemonic=mov operands=dword ptr [esi], 0x7e5c04 class=IMM_STORE
--- hits for 0x7e5c24 ---
  line=225149 addr=0x49ee16 bytes=c706245c7e00 mnemonic=mov operands=dword ptr [esi], 0x7e5c24 class=IMM_STORE
  line=225333 addr=0x49efa6 bytes=c706245c7e00 mnemonic=mov operands=dword ptr [esi], 0x7e5c24 class=IMM_STORE
  line=592347 addr=0x5a68f5 bytes=c7442468245c7e00 mnemonic=mov operands=dword ptr [esp + 0x68], 0x7e5c24 class=IMM_STORE
  line=594748 addr=0x5a86f4 bytes=c7442418245c7e00 mnemonic=mov operands=dword ptr [esp + 0x18], 0x7e5c24 class=IMM_STORE
  line=601532 addr=0x5ad708 bytes=c706245c7e00 mnemonic=mov operands=dword ptr [esi], 0x7e5c24 class=IMM_STORE
  line=926323 addr=0x697927 bytes=c78614290000245c7e00 mnemonic=mov operands=dword ptr [esi + 0x2914], 0x7e5c24 class=IMM_STORE

=== 6. READS VS IMMEDIATE STORES (DECODED SYNTAX) ===
CLASS 0x7e5bc4 total=13 immediate_stores=13 operand_reads=0 other=0
CLASS 0x7e5be4 total=2 immediate_stores=2 operand_reads=0 other=0
CLASS 0x7e5c04 total=7 immediate_stores=4 operand_reads=0 other=3
CLASS 0x7e5c24 total=6 immediate_stores=6 operand_reads=0 other=0

=== 7. BOUNDED PE BYTE VERIFICATION AT EACH TSV HIT ADDRESS ===
--- PE bytes at hit addresses for 0x7e5bc4 ---
  line=223612 addr=0x49df1d tsv_bytes=c706c45b7e00 pe_bytes=c706c45b7e00 equal=True imm_le32=007E5BC4
  line=223801 addr=0x49e134 tsv_bytes=c706c45b7e00 pe_bytes=c706c45b7e00 equal=True imm_le32=007E5BC4
  line=592108 addr=0x5a65ba tsv_bytes=c7442468c45b7e00 pe_bytes=c7442468c45b7e00 equal=True imm_le32=n/a
  line=594501 addr=0x5a8376 tsv_bytes=c7442424c45b7e00 pe_bytes=c7442424c45b7e00 equal=True imm_le32=n/a
  line=770366 addr=0x626423 tsv_bytes=c706c45b7e00 pe_bytes=c706c45b7e00 equal=True imm_le32=007E5BC4
  line=770761 addr=0x6267f8 tsv_bytes=c706c45b7e00 pe_bytes=c706c45b7e00 equal=True imm_le32=007E5BC4
  line=770934 addr=0x6269e4 tsv_bytes=c706c45b7e00 pe_bytes=c706c45b7e00 equal=True imm_le32=007E5BC4
  line=771032 addr=0x626b06 tsv_bytes=c706c45b7e00 pe_bytes=c706c45b7e00 equal=True imm_le32=007E5BC4
  line=771181 addr=0x626caa tsv_bytes=c706c45b7e00 pe_bytes=c706c45b7e00 equal=True imm_le32=007E5BC4
  line=771296 addr=0x626de6 tsv_bytes=c706c45b7e00 pe_bytes=c706c45b7e00 equal=True imm_le32=007E5BC4
  line=771525 addr=0x62706d tsv_bytes=c700c45b7e00 pe_bytes=c700c45b7e00 equal=True imm_le32=007E5BC4
  line=771635 addr=0x62719f tsv_bytes=c700c45b7e00 pe_bytes=c700c45b7e00 equal=True imm_le32=007E5BC4
  line=925969 addr=0x697355 tsv_bytes=c78514290000c45b7e00 pe_bytes=c78514290000c45b7e00 equal=True imm_le32=n/a
--- PE bytes at hit addresses for 0x7e5be4 ---
  line=223358 addr=0x49dbca tsv_bytes=c706e45b7e00 pe_bytes=c706e45b7e00 equal=True imm_le32=007E5BE4
  line=225037 addr=0x49ed13 tsv_bytes=c706e45b7e00 pe_bytes=c706e45b7e00 equal=True imm_le32=007E5BE4
--- PE bytes at hit addresses for 0x7e5c04 ---
  line=224309 addr=0x49e6a5 tsv_bytes=bb045c7e00 pe_bytes=bb045c7e00 equal=True imm_le32=n/a
  line=224449 addr=0x49e7ef tsv_bytes=bf045c7e00 pe_bytes=bf045c7e00 equal=True imm_le32=n/a
  line=224501 addr=0x49e87f tsv_bytes=bf045c7e00 pe_bytes=bf045c7e00 equal=True imm_le32=n/a
  line=225024 addr=0x49eceb tsv_bytes=c706045c7e00 pe_bytes=c706045c7e00 equal=True imm_le32=007E5C04
  line=225364 addr=0x49eff6 tsv_bytes=c706045c7e00 pe_bytes=c706045c7e00 equal=True imm_le32=007E5C04
  line=225395 addr=0x49f046 tsv_bytes=c706045c7e00 pe_bytes=c706045c7e00 equal=True imm_le32=007E5C04
  line=225432 addr=0x49f0a8 tsv_bytes=c706045c7e00 pe_bytes=c706045c7e00 equal=True imm_le32=007E5C04
--- PE bytes at hit addresses for 0x7e5c24 ---
  line=225149 addr=0x49ee16 tsv_bytes=c706245c7e00 pe_bytes=c706245c7e00 equal=True imm_le32=007E5C24
  line=225333 addr=0x49efa6 tsv_bytes=c706245c7e00 pe_bytes=c706245c7e00 equal=True imm_le32=007E5C24
  line=592347 addr=0x5a68f5 tsv_bytes=c7442468245c7e00 pe_bytes=c7442468245c7e00 equal=True imm_le32=n/a
  line=594748 addr=0x5a86f4 tsv_bytes=c7442418245c7e00 pe_bytes=c7442418245c7e00 equal=True imm_le32=n/a
  line=601532 addr=0x5ad708 tsv_bytes=c706245c7e00 pe_bytes=c706245c7e00 equal=True imm_le32=007E5C24
  line=926323 addr=0x697927 tsv_bytes=c78614290000245c7e00 pe_bytes=c78614290000245c7e00 equal=True imm_le32=n/a

=== 8. CONTROLS ===
POSITIVE known store 0x49ee16 (installs base vptr into 0x49ee10 body) and canonical chains for 0x7e5bc4 / 0x7e5c24 reproduced above
NEGATIVE fake tokens hits: {'007E5BC5': 0, '007E5BE5': 0, '007E5C05': 0, '007E5C25': 0}
NEGATIVE plus-one byte controls at COL, TD and vtable differ: see section 3

=== 9. RESULT HASH/COUNTS ===
RESULT_SELF_SHA256=a948df22968aa7af75d23b808f21e35d5c09f32bb3aed31d41f91817d6fee10e (sha256 over all content above, excluding this and the following line)
RESULT_LF=135 RESULT_CR=0 RESULT_BACKTICKS=0 (counts over content above)

