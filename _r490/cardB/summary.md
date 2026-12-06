# R490 Card B - 0x7e8b38 slot classification and interface-chain globals

Requested budget: 80 rounds. Static-only run on t628; gamemd.exe was never started.
One consolidated Python run emitted this summary and evidence.json.

## PE identity and mapping

- path: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- size: 4825360 bytes
- sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- ImageBase: 0x400000; SizeOfHeaders: 0x1000
- section .text VA=0x401000 VS=0x3df38d raw=0x1000 RS=0x3e0000
- section .rdata VA=0x7e1000 VS=0x30074 raw=0x3e1000 RS=0x31000
- section .data VA=0x812000 VS=0x367be4 raw=0x412000 RS=0x6c000
- section .rsrc VA=0xb7a000 VS=0x18128 raw=0x47e000 RS=0x19000
- section .detour VA=0xb93000 VS=0x2718 raw=0x497000 RS=0x3000
- .text span: 0x401000 .. 0x7e1000; 32-slot table VA 0x7e8b38 raw 0x3e8b38; 25-slot table VA 0x7e8b1c raw 0x3e8b1c

## Table dumps and byte audit

- table_32: 32 slots at 0x7e8b38 raw 0x3e8b38; first16 600241000003410010034100d0274d00 at 0x7e8b38/0x3e8b38; last16 c02b4d0030294d00d02c4d0060294d00 at 0x7e8ba8/0x3e8ba8
  dword disposition: inside_text=31 inside_other_section=1 outside_all_sections=0 zero=0
  targets: 0:0x410260 1:0x410300 2:0x410310 3:0x4d27d0 4:0x410450 5:0x4d2510 6:0x4d24a0 7:0x4103e0 8:0x4d2910 9:0x410470 10:0x410480 11:0x4d27b0 12:0x4d27c0 13:0x4d2810 14:0x410490 15:0x4104a0 16:0x4104b0 17:0x410440 18:0x4104c0 19:0x4104f0 20:0x410520 21:0x410530 22:0x410540 23:0x410570 24:0x4d28d0 25:0x8007d0 26:0x4d2d60 27:0x4d29b0 28:0x4d2bc0 29:0x4d2930 30:0x4d2cd0 31:0x4d2960
- table_25: 25 slots at 0x7e8b1c raw 0x3e8b1c; first16 e0054100f00541000006410010024100 at 0x7e8b1c/0x3e8b1c; last16 90044100a0044100b004410040044100 at 0x7e8b70/0x3e8b70
  dword disposition: inside_text=24 inside_other_section=1 outside_all_sections=0 zero=0
  targets: 0:0x4105e0 1:0x4105f0 2:0x410600 3:0x410210 4:0x410220 5:0x410230 6:0x800768 7:0x410260 8:0x410300 9:0x410310 10:0x4d27d0 11:0x410450 12:0x4d2510 13:0x4d24a0 14:0x4103e0 15:0x4d2910 16:0x410470 17:0x410480 18:0x4d27b0 19:0x4d27c0 20:0x4d2810 21:0x410490 22:0x4104a0 23:0x4104b0 24:0x410440

## Slot classification (detail=True through first ret, cap 64)

- table_32 distribution: {"const-stub": 16, "method": 10, "out_of_text": 1, "reset": 4, "thunk": 1}
- table_25 distribution: {"const-stub": 13, "method": 5, "out_of_text": 1, "reset": 2, "thunk": 4}
- exact shared target VAs with 0x7e8b1c: 18 (0x410260 0x410300 0x410310 0x4103e0 0x410440 0x410450 0x410470 0x410480 0x410490 0x4104a0 0x4104b0 0x4d24a0 0x4d2510 0x4d27b0 0x4d27c0 0x4d27d0 0x4d2810 0x4d2910)
- positional equal dwords across the overlapping ranges: 0
- table_32 per-slot families:
  slot  0 0x410260 const-stub  insns=7  ret_off=15    rd=1 wr=0 indirect=0 immediate=0xc 0x410272 0x80004003
  slot  1 0x410300 const-stub  insns=2  ret_off=5     rd=0 wr=0 indirect=0 immediate=0x1 0x4
  slot  2 0x410310 const-stub  insns=2  ret_off=5     rd=0 wr=0 indirect=0 immediate=0x1 0x4
  slot  3 0x4d27d0 const-stub  insns=5  ret_off=13    rd=1 wr=0 indirect=0 immediate=0x8 0x4d27e0 0x80004003
  slot  4 0x410450 method      insns=6  ret_off=14    rd=2 wr=0 indirect=0 immediate=0x4
  slot  5 0x4d2510 reset       insns=64 ret_off=None  rd=12 wr=15 indirect=2 immediate=0x0 0x4 0xa 0x10 0x14 0x4101c0
  slot  6 0x4d24a0 method      insns=50 ret_off=104   rd=12 wr=1 indirect=2 immediate=0x0 0x4 0xc 0x10 0x410320 0x4d24e2
  slot  7 0x4103e0 const-stub  insns=7  ret_off=15    rd=1 wr=0 indirect=0 immediate=0x8 0x4103f2 0x80004003
  slot  8 0x4d2910 thunk       insns=11 ret_off=27    rd=1 wr=0 indirect=0 immediate=0x1 0x4 0x4d1650 0x4d2928 0x7c8b3d
  slot  9 0x410470 const-stub  insns=1  ret_off=0     rd=0 wr=0 indirect=0 immediate=
  slot 10 0x410480 const-stub  insns=1  ret_off=0     rd=0 wr=0 indirect=0 immediate=0x8
  slot 11 0x4d27b0 const-stub  insns=2  ret_off=5     rd=0 wr=0 indirect=0 immediate=0x3d
  slot 12 0x4d27c0 const-stub  insns=2  ret_off=5     rd=0 wr=0 indirect=0 immediate=0x78
  slot 13 0x4d2810 method      insns=64 ret_off=None  rd=15 wr=0 indirect=0 immediate=0x410410 0x4a1d50
  slot 14 0x410490 const-stub  insns=2  ret_off=3     rd=0 wr=0 indirect=0 immediate=0xffffffff
  slot 15 0x4104a0 const-stub  insns=2  ret_off=2     rd=0 wr=0 indirect=0 immediate=
  slot 16 0x4104b0 const-stub  insns=2  ret_off=2     rd=0 wr=0 indirect=0 immediate=
  slot 17 0x410440 const-stub  insns=2  ret_off=2     rd=0 wr=0 indirect=0 immediate=0x1
  slot 18 0x4104c0 method      insns=9  ret_off=32    rd=4 wr=3 indirect=0 immediate=0x4
  slot 19 0x4104f0 method      insns=18 ret_off=42    rd=7 wr=3 indirect=1 immediate=0x8 0xc
  slot 20 0x410520 const-stub  insns=2  ret_off=2     rd=0 wr=0 indirect=0 immediate=
  slot 21 0x410530 const-stub  insns=2  ret_off=2     rd=0 wr=0 indirect=0 immediate=
  slot 22 0x410540 method      insns=18 ret_off=42    rd=7 wr=3 indirect=1 immediate=0x4 0xc
  slot 23 0x410570 const-stub  insns=1  ret_off=0     rd=0 wr=0 indirect=0 immediate=
  slot 24 0x4d28d0 method      insns=18 ret_off=52    rd=4 wr=3 indirect=0 immediate=0x4 0x8 0xff
  slot 25 0x8007d0 out_of_text insns=0  ret_off=None  rd=0 wr=0 indirect=0 immediate=
  slot 26 0x4d2d60 reset       insns=24 ret_off=70    rd=3 wr=4 indirect=0 immediate=0x0 0x1 0x4 0x4d2d87 0x4d2da3 0x7c8b3d
  slot 27 0x4d29b0 method      insns=35 ret_off=70    rd=10 wr=0 indirect=0 immediate=0x1 0x4 0x10 0x4d29d3 0x4d29f0 0x4d29f9
  slot 28 0x4d2bc0 reset       insns=64 ret_off=None  rd=10 wr=10 indirect=0 immediate=0x1 0x4 0x10 0x4d2bfc 0x4d2c0d 0x4d2c11
  slot 29 0x4d2930 reset       insns=19 ret_off=41    rd=2 wr=4 indirect=0 immediate=0x4 0x4d2951 0x7c8b3d
  slot 30 0x4d2cd0 method      insns=27 ret_off=51    rd=7 wr=0 indirect=0 immediate=0x4 0x10 0x4d2ce6 0x4d2cf4 0x4d2cfc 0x4d2cff
  slot 31 0x4d2960 method      insns=5  ret_off=9     rd=1 wr=0 indirect=0 immediate=0x4 0x4d296c

## Slot-copy helpers and globals

- helper 0x4104c0: insns=9 stop=first_ret direct_calls=[]
  0x4104cc mov dword ptr [ecx], edx writes=ecx0x0
  0x4104d4 mov dword ptr [ecx + 4], edx writes=ecx0x4
  0x4104dd mov dword ptr [ecx + 8], edx writes=ecx0x8
- helper 0x4104f0: insns=18 stop=first_ret direct_calls=[]
  0x4104fb call dword ptr [eax + 0x48] writes=
  0x410508 mov dword ptr [edx], esi writes=edx0x0
  0x41050d mov dword ptr [edx + 4], esi writes=edx0x4
  0x410514 mov dword ptr [edx + 8], ecx writes=edx0x8
- helper 0x410540: insns=18 stop=first_ret direct_calls=[]
  0x41054b call dword ptr [eax + 0x48] writes=
  0x410558 mov dword ptr [edx], esi writes=edx0x0
  0x41055d mov dword ptr [edx + 4], esi writes=edx0x4
  0x410564 mov dword ptr [edx + 8], ecx writes=edx0x8
- bounded direct callees decoded: 0
- .text lite scan: chunks=62 size=65536 instructions=1394300 resync=0
- 0x887680: 2 scan hits
- 0x887684: 2 scan hits
- 0x887688: 2 scan hits
- hits inside slot-copy helpers: 3; hits inside bounded callees: 0
  hit 0x410112 mov dword ptr [0x887680], eax access=write helper=[] table_const_near=[]
  hit 0x410117 mov dword ptr [0x887684], eax access=write helper=[] table_const_near=[]
  hit 0x41011c mov dword ptr [0x887688], eax access=write helper=[] table_const_near=[]
  hit 0x4104c4 mov edx, dword ptr [0x887680] access=read helper=['0x4104c0'] table_const_near=[]
  hit 0x4104ce mov edx, dword ptr [0x887684] access=read helper=['0x4104c0'] table_const_near=[]
  hit 0x4104d7 mov edx, dword ptr [0x887688] access=read helper=['0x4104c0'] table_const_near=[]
- linkage: 3 global reads occur in slot-copy helper 0x4104c0 (one read per triple member), but no table constant appears in the same bounded context and no global reference occurs in the other helpers or bounded callees; a two-table consumer is not measured

## Controls and self-tests

- positive_known_leaf_0x4d28d0_reads_ecx_34_38: PASS
  measured disps ['0x34', '0x38'] expected ['0x34', '0x38']
- positive_known_0x7e8b1c_thunks: PASS
- negative_shifted_dword_and_deadbeef_at_table_bases: PASS
  {"table_25": {"deadbeef_at_base": false, "exact_bytes": "e0054100", "exact_dword": "0x4105e0", "plus1_bytes": "054100", "plus1_equals_exact_prefix": false, "plus2_bytes": "4100", "plus2_equals_exact_prefix": false, "raw_offset": "0x3e8b1c"}, "table_32": {"deadbeef_at_base": false, "exact_bytes": "60024100", "exact_dword": "0x410260", "plus1_bytes": "024100", "plus1_equals_exact_prefix": false, "plus2_bytes": "4100", "plus2_equals_exact_prefix": false, "raw_offset": "0x3e8b38"}}
  deadbeef counts {"table_32": 0, "table_25": 0}
- self_test sha256_is_64_hex: PASS
- self_test image_base_0x400000: PASS
- self_test text_section_nonempty: PASS
- self_test chunk_size_le_64k: PASS
- self_test table32_slot_count: PASS
- self_test table25_slot_count: PASS
- self_test va_to_raw_table_bases: PASS
- self_test lite_scan_positive: PASS
- self_test detail_decode_bounded: PASS
- self_test helper_decode_bounded: PASS
- self_test positive_controls_pass: PASS
- self_test negative_controls_pass: PASS
- self_test all_pass: PASS

## Verdict

- 32-slot classification counts: {"const-stub": 16, "method": 10, "out_of_text": 1, "reset": 4, "thunk": 1}
- 25-slot classification counts for comparison: {"const-stub": 13, "method": 5, "out_of_text": 1, "reset": 2, "thunk": 4}
- exact shared target VAs with 0x7e8b1c: 18
- global-reference hit counts: 0x887680=2 0x887684=2 0x887688=2
- One slot-copy helper reads the global triple, but no table constant appears in the same bounded context and no other helper or bounded callee references the globals. A consumer that reads one table and writes the other was not measured; runtime identity remains undecidable.
- Undecidable without a runtime object dump or trace: which concrete object owns each installed table pointer, whether the two tables belong to one object with two interfaces or to two distinct objects, the exact concrete AddRef/Release versus other method names, and whether any of the 32 targets is reached through the indirect dispatch sites found in earlier rounds.

Failed controls: none
Failed self-tests: none
