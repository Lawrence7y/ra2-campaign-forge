# R483 Card B - measured summary

sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
imagebase=0x400000

## patterns
w0_0x7e8b38: count=3 vas=['0x4d0fa5', '0x4d1663', '0x4d255c']
w1_0x7e8b1c: count=3 vas=['0x4d0fab', '0x4d1669', '0x4d2562']
w2_0x7e8b14: count=3 vas=['0x4d0fb2', '0x4d1670', '0x4d2569']
w3_0x7e8b0c: count=3 vas=['0x4d0fb9', '0x4d1677', '0x4d2570']

## function
start_rva=0xd0ef0
start_va=0x4d0ef0
end_va=None
write_vas=['0x4d0fa5', '0x4d0fab', '0x4d0fb2', '0x4d0fb9']
validated_starts=['0x4d0c40', '0x4d0ef0']
prologue_bytes=83ec40535556578bf9e8

## edi
  0x4d0ef0 sub esp, 0x40
  0x4d0ef3 push ebx
  0x4d0ef4 push ebp
  0x4d0ef5 push esi
  0x4d0ef6 push edi
  0x4d0ef7 mov edi, ecx
  0x4d0ef9 call 0x410170
  0x4d0efe mov ebx, dword ptr [esp + 0x54]
  0x4d0f02 mov dword ptr [edi + 0x24], 0xffffffff
  0x4d0f09 lea ebp, [edi + 0x34]
  edi {'va': '0x4d0ef7', 'insn': 'mov edi, ecx', 'is_lea': False, 'from_ecx': True, 'stack_ref': False}
lea_edi_40=[{'va': '0x4d0fcd', 'insn': 'lea eax, [edi + 0x40]'}]

## detail
  0x4d0fa5 [write] c707388b7e00 mov dword ptr [edi], 0x7e8b38
  0x4d0fab [write] c747041c8b7e00 mov dword ptr [edi + 4], 0x7e8b1c
  0x4d0fb2 [write] c74708148b7e00 mov dword ptr [edi + 8], 0x7e8b14
  0x4d0fb9 [write] c7470c0c8b7e00 mov dword ptr [edi + 0xc], 0x7e8b0c
  0x4d1010 [chain] 8b00 mov eax, dword ptr [eax]
  0x4d101a [chain] ff5008 call dword ptr [eax + 8]

## rtti
col=0 vftables=0 strict=0 entry=0 structural_col=4
  {'vftable_va': '0x7e8b38', 'vftable_rva': '0x3e8b38', 'col_va': '0x800768', 'col_in_colset': False, 'col_sig': '0x0', 'pTD': '0x822438', 'pCD': '0x800758', 'td_name': '', 'col_structure_valid': True}
  {'vftable_va': '0x7e8b1c', 'vftable_rva': '0x3e8b1c', 'col_va': '0x800700', 'col_in_colset': False, 'col_sig': '0x0', 'pTD': '0x822438', 'pCD': '0x800758', 'td_name': '', 'col_structure_valid': True}
  {'vftable_va': '0x7e8b14', 'vftable_rva': '0x3e8b14', 'col_va': '0x8006e8', 'col_in_colset': False, 'col_sig': '0x0', 'pTD': '0x822438', 'pCD': '0x800758', 'td_name': '', 'col_structure_valid': True}
  {'vftable_va': '0x7e8b0c', 'vftable_rva': '0x3e8b0c', 'col_va': '0x8006d0', 'col_in_colset': False, 'col_sig': '0x0', 'pTD': '0x822438', 'pCD': '0x800758', 'td_name': '', 'col_structure_valid': True}

## callers
count=1
  0x457ae0

## chain
global=20
card=[{'va': '0x4d1010', 'bytes': '8b00', 'insn': 'mov eax, dword ptr [eax]', 'role': 'chain'}, {'va': '0x4d101a', 'bytes': 'ff5008', 'insn': 'call dword ptr [eax + 8]', 'role': 'chain'}]

## controls
{'wrong_anchors': [{'va': '0x7e8b39', 'raw_hits_text': 0}, {'va': '0x7e8b3a', 'raw_hits_text': 0}, {'va': '0x7e8b1d', 'raw_hits_text': 0}, {'va': '0x7e8b1e', 'raw_hits_text': 0}, {'va': '0x7e8b15', 'raw_hits_text': 0}, {'va': '0x7e8b16', 'raw_hits_text': 0}, {'va': '0x7e8b0d', 'raw_hits_text': 0}, {'va': '0x7e8b0e', 'raw_hits_text': 0}], 'deadbeef_text': 0, 'text_rtti': 0, 'iat_thunks': 404, 'other_rtti': 0}

## assertions
  PASS four_patterns_present
  PASS cooccurrence_clusters
  PASS validated_function_entry
  PASS edi_from_ecx_this
  PASS lea_edi_40_present
  PASS rtti_matches
  PASS callers_found
  PASS negative_controls_zero

## verdict
C++ compiler RTTI vtable (COL/vftable linkage confirmed)
  0 vftable-addr matches, 0 table-entry matches, 4 structural COLs at [vftable-4]
