R297AG Card A evidence
binary=/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
tsv=/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
image_base=0x400000
tsv_lines=1392706 parsed_rows=1392706 bad_rows=0 unique_bytes=177386
schema_source=inferred:401000	53	push	ebx

CHECKS
CHECK binary-sha256: PASS | expected=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 observed=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
CHECK tsv-sha256: PASS | expected=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e observed=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
CHECK tsv-parse: PASS | rows=1392706 bad_rows=0 unique_bytes=177386
CHECK e8e9-rel32-operand-agreement-for-full-rel32-rows: PASS | full_rel32_rows=71538 full_rel32_mismatches=0 operand_only_rows=7 operand_only_mismatches=7
CHECK no-exact-decoded-rel32-edges: FAIL | decoded_rel32_edges=1 operand_only_target_hits=0 targets=0x5be9a5,0x5be9b0
CHECK raw-only-scan-performed: PASS | raw_e8e9_hits=1 raw_disp_hits={'0x5be9b0': 1, '0x5be9a5': 0}
CHECK ret-anchors-pe-confirmed: PASS | [{'label': 'preceding', 'addr': '0x6a4f10', 'tsv_bytes': 'c3', 'pe_bytes': 'c3', 'file_off': '0x2a4f10', 'match': True}, {'label': 'next', 'addr': '0x6a4fed', 'tsv_bytes': 'c20400', 'pe_bytes': 'c20400', 'file_off': '0x2a4fed', 'match': True}]
CHECK body-small-window-decode: PASS | body_rows=78 decoded=78 missing=[] extra=[]
CHECK ecx-derived-writes-listed: PASS | ecx_writes=11 all_mem_writes=11
CHECK no-allocator-heap-import-in-body: PASS | ff15_calls=0 allocator_heap_imports=0
CHECK no-fresh-eax-into-base-register: PASS | fresh_moves=0 mem_bases=['edi', 'esi', 'esp']
CHECK positive-control: PASS | bytes=e8f1600000 at=0x40100a decoded=call 0x407100 expected=0x407100
CHECK negative-control: PASS | addr=0x6d024e byte=0x8b expected-not=0xc3

FINAL H2 | mixed discriminator evidence: exact decoded rel32 edge 0x5be0a8 -> 0x5be9b0 exists and is branch-guarded, but 0x6a4f20 has 0 allocator/heap imports and 0 fresh eax-to-base moves; all 11 body writes are ecx-derived in-place, so H1's allocator clause fails while H2's no-edge clause is the only failed condition

SECTION 1 hashes and corpus shape
binary_sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
tsv_sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
address_sorted_dict_entries=1392706
bytes_dictionary_entries=177386

SECTION 2 decoded direct E8/E9 rel32 edges
e8e9_rows_total=71545
e8e9_full_rel32_rows=71538
operand_only_byte_rows=7
rel32_operand_mismatches=0
operand_only_rows_counted_as_rel32_mismatches=false
all_mismatch_samples=[{'addr': '0x480fff', 'bytes': 'e8', 'operand': '0xe8', 'reason': 'operand-only-byte-no-rel32'}, {'addr': '0x4b0ffd', 'bytes': 'e8', 'operand': '0xe8', 'reason': 'operand-only-byte-no-rel32'}, {'addr': '0x570ffc', 'bytes': 'e8', 'operand': '0xe8', 'reason': 'operand-only-byte-no-rel32'}, {'addr': '0x5f0fff', 'bytes': 'e9', 'operand': '0xe9', 'reason': 'operand-only-byte-no-rel32'}, {'addr': '0x740ffc', 'bytes': 'e8', 'operand': '0xe8', 'reason': 'operand-only-byte-no-rel32'}, {'addr': '0x790fff', 'bytes': 'e8', 'operand': '0xe8', 'reason': 'operand-only-byte-no-rel32'}, {'addr': '0x7c0ffc', 'bytes': 'e8', 'operand': '0xe8', 'reason': 'operand-only-byte-no-rel32'}]
decoded_rel32_edges_to_targets=1
  {'addr': '0x5be0a8', 'opcode': '0xe8', 'bytes': 'e803090000', 'operand': '0x5be9b0', 'target': '0x5be9b0', 'decode_status': 'rel32'}
exact_edges_to_targets_including_operand_only=1
  {'addr': '0x5be0a8', 'opcode': '0xe8', 'bytes': 'e803090000', 'operand': '0x5be9b0', 'target': '0x5be9b0', 'decode_status': 'rel32'}
caller_guard_or_shared_parent_analysis_for_decoded_rel32_edges:
  {'caller': '0x5be0a8', 'parent_start': '0x5bdf67', 'parent_guards': 19, 'near12_guards': 4, 'near_guard_rows': [{'addr': '0x5be095', 'insn': 'test eax, eax'}, {'addr': '0x5be097', 'insn': 'jl 0x5be6b8'}, {'addr': '0x5be09d', 'insn': 'test ebp, ebp'}, {'addr': '0x5be09f', 'insn': 'je 0x5be0be'}]}
shared_parents={'0x5bdf67': ['0x5be0a8']}

SECTION 3 raw-only PE rel32 displacement search (not decoded control-flow edges)
raw_e8e9_opcode_hits_to_targets=1
  {'file_off': '0x1be0a8', 'va': '0x5be0a8', 'opcode': '0xe8', 'bytes': 'e803090000', 'target': '0x5be9b0', 'section': '.text', 'classification': 'pe_matches_tsv_rel32'}
raw_displacement_windows_to_targets_counts={'0x5be9b0': 1, '0x5be9a5': 0}
  target=0x5be9a5 first_windows=[]
  target=0x5be9b0 first_windows=[{'disp_off': '0x1be0a9', 'disp_va': '0x5be0a9', 'disp_bytes': '03090000', 'section': '.text'}]
raw_only_label=byte-pattern-hits-not-counted-as-decoded-edges

SECTION 4 ret-bounded body of 0x6a4f20
preceding_ret=0x6a4f10
next_ret=0x6a4fed
pe_window_file_off=0x2a4f10 pe_window_end_off=0x2a4ff0 window_bytes=224
anchor={'label': 'preceding', 'addr': '0x6a4f10', 'tsv_bytes': 'c3', 'pe_bytes': 'c3', 'file_off': '0x2a4f10', 'match': True}
anchor={'label': 'next', 'addr': '0x6a4fed', 'tsv_bytes': 'c20400', 'pe_bytes': 'c20400', 'file_off': '0x2a4fed', 'match': True}
all_tsv_rows_in_body=78
addr tsv_bytes tsv_insn | capstone_detail_decode
  0x6a4f10 c3 ret | ret  | file_off=0x2a4f10
  0x6a4f11 90 nop | nop  | file_off=0x2a4f11
  0x6a4f12 90 nop | nop  | file_off=0x2a4f12
  0x6a4f13 90 nop | nop  | file_off=0x2a4f13
  0x6a4f14 90 nop | nop  | file_off=0x2a4f14
  0x6a4f15 90 nop | nop  | file_off=0x2a4f15
  0x6a4f16 90 nop | nop  | file_off=0x2a4f16
  0x6a4f17 90 nop | nop  | file_off=0x2a4f17
  0x6a4f18 90 nop | nop  | file_off=0x2a4f18
  0x6a4f19 90 nop | nop  | file_off=0x2a4f19
  0x6a4f1a 90 nop | nop  | file_off=0x2a4f1a
  0x6a4f1b 90 nop | nop  | file_off=0x2a4f1b
  0x6a4f1c 90 nop | nop  | file_off=0x2a4f1c
  0x6a4f1d 90 nop | nop  | file_off=0x2a4f1d
  0x6a4f1e 90 nop | nop  | file_off=0x2a4f1e
  0x6a4f1f 90 nop | nop  | file_off=0x2a4f1f
  0x6a4f20 8b442404 mov eax, dword ptr [esp + 4] | mov eax, dword ptr [esp + 4] | file_off=0x2a4f20
  0x6a4f24 53 push ebx | push ebx | file_off=0x2a4f24
  0x6a4f25 55 push ebp | push ebp | file_off=0x2a4f25
  0x6a4f26 56 push esi | push esi | file_off=0x2a4f26
  0x6a4f27 57 push edi | push edi | file_off=0x2a4f27
  0x6a4f28 8bf9 mov edi, ecx | mov edi, ecx | file_off=0x2a4f28
  0x6a4f2a 50 push eax | push eax | file_off=0x2a4f2a
  0x6a4f2b e810790000 call 0x6ac840 | call 0x6ac840 | file_off=0x2a4f2b
  0x6a4f30 33db xor ebx, ebx | xor ebx, ebx | file_off=0x2a4f30
  0x6a4f32 8d8f24120000 lea ecx, [edi + 0x1224] | lea ecx, [edi + 0x1224] | file_off=0x2a4f32
  0x6a4f38 53 push ebx | push ebx | file_off=0x2a4f38
  0x6a4f39 53 push ebx | push ebx | file_off=0x2a4f39
  0x6a4f3a e831a7d8ff call 0x42f670 | call 0x42f670 | file_off=0x2a4f3a
  0x6a4f3f 53 push ebx | push ebx | file_off=0x2a4f3f
  0x6a4f40 53 push ebx | push ebx | file_off=0x2a4f40
  0x6a4f41 8d8f5c120000 lea ecx, [edi + 0x125c] | lea ecx, [edi + 0x125c] | file_off=0x2a4f41
  0x6a4f47 e884790000 call 0x6ac8d0 | call 0x6ac8d0 | file_off=0x2a4f47
  0x6a4f4c 8db778120000 lea esi, [edi + 0x1278] | lea esi, [edi + 0x1278] | file_off=0x2a4f4c
  0x6a4f52 bd16000000 mov ebp, 0x16 | mov ebp, 0x16 | file_off=0x2a4f52
  0x6a4f57 53 push ebx | push ebx | file_off=0x2a4f57
  0x6a4f58 53 push ebx | push ebx | file_off=0x2a4f58
  0x6a4f59 8bce mov ecx, esi | mov ecx, esi | file_off=0x2a4f59
  0x6a4f5b e870790000 call 0x6ac8d0 | call 0x6ac8d0 | file_off=0x2a4f5b
  0x6a4f60 83c618 add esi, 0x18 | add esi, 0x18 | file_off=0x2a4f60
  0x6a4f63 4d dec ebp | dec ebp | file_off=0x2a4f63
  0x6a4f64 75f1 jne 0x6a4f57 | jne 0x6a4f57 | file_off=0x2a4f64
  0x6a4f66 53 push ebx | push ebx | file_off=0x2a4f66
  0x6a4f67 8d8f00150000 lea ecx, [edi + 0x1500] | lea ecx, [edi + 0x1500] | file_off=0x2a4f67
  0x6a4f6d e88ecbe4ff call 0x4f1b00 | call 0x4f1b00 | file_off=0x2a4f6d
  0x6a4f72 8d8fc0140000 lea ecx, [edi + 0x14c0] | lea ecx, [edi + 0x14c0] | file_off=0x2a4f72
  0x6a4f78 c70744037f00 mov dword ptr [edi], 0x7f0344 | mov dword ptr [edi], 0x7f0344 | file_off=0x2a4f78
  0x6a4f7e e85d0cd6ff call 0x405be0 | call 0x405be0 | file_off=0x2a4f7e
  0x6a4f83 8d8f24150000 lea ecx, [edi + 0x1524] | lea ecx, [edi + 0x1524] | file_off=0x2a4f83
  0x6a4f89 e8b23c0200 call 0x6c8c40 | call 0x6c8c40 | file_off=0x2a4f89
  0x6a4f8e 898720150000 mov dword ptr [edi + 0x1520], eax | mov dword ptr [edi + 0x1520], eax | file_off=0x2a4f8e
  0x6a4f94 899f28150000 mov dword ptr [edi + 0x1528], ebx | mov dword ptr [edi + 0x1528], ebx | file_off=0x2a4f94
  0x6a4f9a c70754ff7e00 mov dword ptr [edi], 0x7eff54 | mov dword ptr [edi], 0x7eff54 | file_off=0x2a4f9a
  0x6a4fa0 8db744150000 lea esi, [edi + 0x1544] | lea esi, [edi + 0x1544] | file_off=0x2a4fa0
  0x6a4fa6 bd04000000 mov ebp, 4 | mov ebp, 4 | file_off=0x2a4fa6
  0x6a4fab 891e mov dword ptr [esi], ebx | mov dword ptr [esi], ebx | file_off=0x2a4fab
  0x6a4fad 885e04 mov byte ptr [esi + 4], bl | mov byte ptr [esi + 4], bl | file_off=0x2a4fad
  0x6a4fb0 8b0d84eda800 mov ecx, dword ptr [0xa8ed84] | mov ecx, dword ptr [0xa8ed84] | file_off=0x2a4fb0
  0x6a4fb6 68c0c76a00 push 0x6ac7c0 | push 0x6ac7c0 | file_off=0x2a4fb6
  0x6a4fbb 6a4b push 0x4b | push 0x4b | file_off=0x2a4fbb
  0x6a4fbd 8d5658 lea edx, [esi + 0x58] | lea edx, [esi + 0x58] | file_off=0x2a4fbd
  0x6a4fc0 6a34 push 0x34 | push 0x34 | file_off=0x2a4fc0
  0x6a4fc2 894e08 mov dword ptr [esi + 8], ecx | mov dword ptr [esi + 8], ecx | file_off=0x2a4fc2
  0x6a4fc5 895e10 mov dword ptr [esi + 0x10], ebx | mov dword ptr [esi + 0x10], ebx | file_off=0x2a4fc5
  0x6a4fc8 52 push edx | push edx | file_off=0x2a4fc8
  0x6a4fc9 895e14 mov dword ptr [esi + 0x14], ebx | mov dword ptr [esi + 0x14], ebx | file_off=0x2a4fc9
  0x6a4fcc c7461801000000 mov dword ptr [esi + 0x18], 1 | mov dword ptr [esi + 0x18], 1 | file_off=0x2a4fcc
  0x6a4fd3 e81819d6ff call 0x4068f0 | call 0x4068f0 | file_off=0x2a4fd3
  0x6a4fd8 81c6940f0000 add esi, 0xf94 | add esi, 0xf94 | file_off=0x2a4fd8
  0x6a4fde 4d dec ebp | dec ebp | file_off=0x2a4fde
  0x6a4fdf 75ca jne 0x6a4fab | jne 0x6a4fab | file_off=0x2a4fdf
  0x6a4fe1 c70758307f00 mov dword ptr [edi], 0x7f3058 | mov dword ptr [edi], 0x7f3058 | file_off=0x2a4fe1
  0x6a4fe7 8bc7 mov eax, edi | mov eax, edi | file_off=0x2a4fe7
  0x6a4fe9 5f pop edi | pop edi | file_off=0x2a4fe9
  0x6a4fea 5e pop esi | pop esi | file_off=0x2a4fea
  0x6a4feb 5d pop ebp | pop ebp | file_off=0x2a4feb
  0x6a4fec 5b pop ebx | pop ebx | file_off=0x2a4fec
  0x6a4fed c20400 ret 4 | ret 4 | file_off=0x2a4fed
capstone_decoded_instructions=78
decoded_missing_tsv_addresses=[]
extra_decoded_addresses_first20=[]

SECTION 5 allocator/heap, direct calls, ecx-derived writes, fresh-pointer moves
ff15_calls=0
allocator_heap_import_calls=0
direct_e8_calls=8
  {'addr': '0x6a4f2b', 'bytes': 'e810790000', 'target': '0x6ac840', 'insn': 'call 0x6ac840'}
  {'addr': '0x6a4f3a', 'bytes': 'e831a7d8ff', 'target': '0x42f670', 'insn': 'call 0x42f670'}
  {'addr': '0x6a4f47', 'bytes': 'e884790000', 'target': '0x6ac8d0', 'insn': 'call 0x6ac8d0'}
  {'addr': '0x6a4f5b', 'bytes': 'e870790000', 'target': '0x6ac8d0', 'insn': 'call 0x6ac8d0'}
  {'addr': '0x6a4f6d', 'bytes': 'e88ecbe4ff', 'target': '0x4f1b00', 'insn': 'call 0x4f1b00'}
  {'addr': '0x6a4f7e', 'bytes': 'e85d0cd6ff', 'target': '0x405be0', 'insn': 'call 0x405be0'}
  {'addr': '0x6a4f89', 'bytes': 'e8b23c0200', 'target': '0x6c8c40', 'insn': 'call 0x6c8c40'}
  {'addr': '0x6a4fd3', 'bytes': 'e81819d6ff', 'target': '0x4068f0', 'insn': 'call 0x4068f0'}
eax_moves_derived_from_ecx_during_body=1
  {'addr': '0x6a4fe7', 'bytes': '8bc7', 'insn': 'mov eax, edi', 'src_regs': ['edi'], 'src_mem_derived': False}
all_memory_writes=11
ecx_derived_memory_writes=11
  {'addr': '0x6a4f78', 'bytes': 'c70744037f00', 'insn': 'mov dword ptr [edi], 0x7f0344', 'base': 'edi', 'index': 'none', 'ecx_derived': True}
  {'addr': '0x6a4f8e', 'bytes': '898720150000', 'insn': 'mov dword ptr [edi + 0x1520], eax', 'base': 'edi', 'index': 'none', 'ecx_derived': True}
  {'addr': '0x6a4f94', 'bytes': '899f28150000', 'insn': 'mov dword ptr [edi + 0x1528], ebx', 'base': 'edi', 'index': 'none', 'ecx_derived': True}
  {'addr': '0x6a4f9a', 'bytes': 'c70754ff7e00', 'insn': 'mov dword ptr [edi], 0x7eff54', 'base': 'edi', 'index': 'none', 'ecx_derived': True}
  {'addr': '0x6a4fab', 'bytes': '891e', 'insn': 'mov dword ptr [esi], ebx', 'base': 'esi', 'index': 'none', 'ecx_derived': True}
  {'addr': '0x6a4fad', 'bytes': '885e04', 'insn': 'mov byte ptr [esi + 4], bl', 'base': 'esi', 'index': 'none', 'ecx_derived': True}
  {'addr': '0x6a4fc2', 'bytes': '894e08', 'insn': 'mov dword ptr [esi + 8], ecx', 'base': 'esi', 'index': 'none', 'ecx_derived': True}
  {'addr': '0x6a4fc5', 'bytes': '895e10', 'insn': 'mov dword ptr [esi + 0x10], ebx', 'base': 'esi', 'index': 'none', 'ecx_derived': True}
  {'addr': '0x6a4fc9', 'bytes': '895e14', 'insn': 'mov dword ptr [esi + 0x14], ebx', 'base': 'esi', 'index': 'none', 'ecx_derived': True}
  {'addr': '0x6a4fcc', 'bytes': 'c7461801000000', 'insn': 'mov dword ptr [esi + 0x18], 1', 'base': 'esi', 'index': 'none', 'ecx_derived': True}
  {'addr': '0x6a4fe1', 'bytes': 'c70758307f00', 'insn': 'mov dword ptr [edi], 0x7f3058', 'base': 'edi', 'index': 'none', 'ecx_derived': True}
non_ecx_derived_memory_writes=0
memory_base_registers_used=['edi', 'esi', 'esp']
fresh_eax_moves_into_body_base_register=0

SECTION 6 controls
positive_control_addr=0x40100a synthetic_bytes=e8f1600000 decoded=call 0x407100 result=PASS
positive_control_tsv_row=e8f1600000 call 0x407100
negative_control_addr=0x6d024e file_off=0x2d024e section=.text byte=0x8b result=PASS

FINAL H2 | mixed discriminator evidence: exact decoded rel32 edge 0x5be0a8 -> 0x5be9b0 exists and is branch-guarded, but 0x6a4f20 has 0 allocator/heap imports and 0 fresh eax-to-base moves; all 11 body writes are ecx-derived in-place, so H1's allocator clause fails while H2's no-edge clause is the only failed condition
