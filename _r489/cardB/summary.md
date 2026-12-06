# R489 Card B - 80 rounds - independent call-site field-origin test for disp 0x60

Static-only run. gamemd.exe was never started. All numbers below are measured by this script.

## File and PE identity

- path: ra2bench/gamemd.exe
- size: 4825360 bytes
- sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- image base: 0x400000
- sections: .text va=0x1000 vs=0x3df38d raw=0x1000 rs=0x3e0000; .rdata va=0x3e1000 vs=0x30074 raw=0x3e1000 rs=0x31000; .data va=0x412000 vs=0x367be4 raw=0x412000 rs=0x6c000; .rsrc va=0x77a000 vs=0x18128 raw=0x47e000 rs=0x19000; .detour va=0x793000 vs=0x2718 raw=0x497000 rs=0x3000

## Full .text linear scan

- decoder: disasm_lite, detail=False, manual byte resync
- chunk size: 65536 bytes; chunk count: 62
- total instructions decoded: 1394161
- resync events: 139
- call dword ptr [reg + disp]: 18078
- call dword ptr [reg] with no displacement: 817
- displacement histogram restricted to 0x60 / 0xc: 0x60 = 234, 0xc = 1525
- 0x60 call source registers: {"eax": 88, "ecx": 35, "edx": 111}

## Backward definition analysis (32 decoded instructions, same chunk only)

- disp 0x60 sites: 234
- mov reg,[base+disp] with disp 0 or 4: 233
- unknown definitions: 1
- no definition in 32-instruction window: 0
- top 20 definition patterns:
 1. mov_reg_mem(base=ecx,disp=0x0) : 112
 2. mov_reg_mem(base=esi,disp=0x0) : 39
 3. mov_reg_mem(base=eax,disp=0x0) : 32
 4. mov_reg_mem(base=edi,disp=0x0) : 20
 5. mov_reg_mem(base=ebp,disp=0x0) : 15
 6. mov_reg_mem(base=ebx,disp=0x0) : 13
 7. mov_reg_mem(base=esi,disp=0x4) : 2
 8. unknown : 1

## Raw 64-byte locality (64 bytes immediately before each call offset)

- table constants: 0x7e8b38, 0x7e8b1c
- raw dword hit counts: 0x7e8b38 = 8, 0x7e8b1c = 8
- decoded immediate dword writers mapped from raw hits: 16
- sites with any table-constant writer in the 64-byte locality: 0
- none
- sites where a same-base writer matches a mov reg,[base+0 or +4] definition: 0
- none

Locality is raw byte proximity. It is not proof that two sites dispatch on the same runtime object or vtable.

## Bounded detail=True pass

- selected: 1 sites (known call plus up to 12 filtered candidates), 24 instructions before and 8 after
- sites whose source chain reaches a table constant in that bounded window: 0
- 0x4d266e reason=known_control chain_to_constant=False last_def=mov edx, dword ptr [edi]

## Controls and self-tests

- raw_dword_0x7e8b38_has_hit : PASS (count=8)
- raw_dword_deadbeef_zero_hits : PASS (count=0)
- shift_plus1_zero_at_0xd255e : PASS ({'installer_raw_offset': '0xd255e', 'expected_dword': '0x7e8b38', 'exact_match': True, 'plus1_match': False, 'plus2_match': False, 'deadbeef_at_offset': False})
- shift_plus2_zero_at_0xd255e : PASS ({'installer_raw_offset': '0xd255e', 'expected_dword': '0x7e8b38', 'exact_match': True, 'plus1_match': False, 'plus2_match': False, 'deadbeef_at_offset': False})
- deadbeef_zero_at_0xd255e : PASS ({'installer_raw_offset': '0xd255e', 'expected_dword': '0x7e8b38', 'exact_match': True, 'plus1_match': False, 'plus2_match': False, 'deadbeef_at_offset': False})
- exact_match_at_0xd255e : PASS ({'installer_raw_offset': '0xd255e', 'expected_dword': '0x7e8b38', 'exact_match': True, 'plus1_match': False, 'plus2_match': False, 'deadbeef_at_offset': False})
- shift_plus1_zero_at_0xd2565 : PASS ({'installer_raw_offset': '0xd2565', 'expected_dword': '0x7e8b1c', 'exact_match': True, 'plus1_match': False, 'plus2_match': False, 'deadbeef_at_offset': False})
- shift_plus2_zero_at_0xd2565 : PASS ({'installer_raw_offset': '0xd2565', 'expected_dword': '0x7e8b1c', 'exact_match': True, 'plus1_match': False, 'plus2_match': False, 'deadbeef_at_offset': False})
- deadbeef_zero_at_0xd2565 : PASS ({'installer_raw_offset': '0xd2565', 'expected_dword': '0x7e8b1c', 'exact_match': True, 'plus1_match': False, 'plus2_match': False, 'deadbeef_at_offset': False})
- exact_match_at_0xd2565 : PASS ({'installer_raw_offset': '0xd2565', 'expected_dword': '0x7e8b1c', 'exact_match': True, 'plus1_match': False, 'plus2_match': False, 'deadbeef_at_offset': False})
- known_0x4d266e_def_is_0x4d2665_mov_edx_edi : PASS ({'kind': 'mov_reg_mem', 'base': 'edi', 'disp': 0, 'has_disp': False, 'text': 'mov edx, dword ptr [edi]'})

- sha256_matches_preflight : PASS (73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476)
- image_base_0x400000 : PASS (0x400000)
- chunk_size_within_64KB : PASS (65536)
- total_instructions_positive : PASS (1394161)
- disp_0x60_count_matches_R488_234 : PASS (234)
- detail_selection_bounded : PASS (1)

## Verdict

Among 234 independent call dword ptr [reg+0x60] sites, 233 have a mov reg,[base+0] or mov reg,[base+4] definition in the 32-instruction backward window, and 0 have a same-base table-constant immediate write in the measured preceding locality. The known site 0x4d266e was recovered with its 0x4d2665 mov edx,[edi] definition: PASS.

A shared vtable interface cannot be confirmed from these observations alone. To distinguish a shared interface from unrelated objects, get a runtime trace or memory dump at each call: the actual pointer value loaded into the call register, the object base and its constructor path, the table address stored at that base, and a target-address comparison against the eight installer vtables. Cross-function data-flow and a control-flow graph would also be needed, because the 32-instruction window deliberately stops at chunk and function-unknown boundaries.

Failed controls: none
Failed self-tests: none
