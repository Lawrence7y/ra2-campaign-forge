# R488 Card B - independent xref test for indirect call sites and table pointers

Task header: 80 rounds explicitly requested. Static-only t628 run; gamemd.exe was not started.

## Binary identity

- Size: 4825360 bytes
- SHA256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- Image base: 0x400000
- Sections: .text va=0x401000 raw=0x1000 size=0x3e0000, .rdata va=0x7e1000 raw=0x3e1000 size=0x31000, .data va=0x812000 raw=0x412000 size=0x6c000, .rsrc va=0xb7a000 raw=0x47e000 size=0x19000, .detour va=0xb93000 raw=0x497000 size=0x3000

## Full .text lite scan

- Chunks (<=64KB each): 62
- Total decoded instructions: 1394300
- Resync events (address gaps from invalid bytes): 139
- call [reg+disp]: 18082 ; call [reg] with no explicit disp: 820
- Per-chunk: 0x401000-0x411000 instr=25960 resync=0; 0x411000-0x421000 instr=23747 resync=1; 0x421000-0x431000 instr=22841 resync=0; 0x431000-0x441000 instr=22924 resync=2; 0x441000-0x451000 instr=20069 resync=4; 0x451000-0x461000 instr=20853 resync=1; 0x461000-0x471000 instr=21078 resync=3; 0x471000-0x481000 instr=23361 resync=2; 0x481000-0x491000 instr=22287 resync=2; 0x491000-0x4a1000 instr=25659 resync=2; 0x4a1000-0x4b1000 instr=23338 resync=4; 0x4b1000-0x4c1000 instr=20966 resync=0; 0x4c1000-0x4d1000 instr=23622 resync=2; 0x4d1000-0x4e1000 instr=22442 resync=1; 0x4e1000-0x4f1000 instr=27065 resync=0; 0x4f1000-0x501000 instr=21678 resync=3; 0x501000-0x511000 instr=22991 resync=1; 0x511000-0x521000 instr=21890 resync=7; 0x521000-0x531000 instr=22509 resync=3; 0x531000-0x541000 instr=23700 resync=0; 0x541000-0x551000 instr=21325 resync=1; 0x551000-0x561000 instr=23567 resync=0; 0x561000-0x571000 instr=19179 resync=1; 0x571000-0x581000 instr=20416 resync=2; 0x581000-0x591000 instr=22363 resync=1; 0x591000-0x5a1000 instr=19673 resync=2; 0x5a1000-0x5b1000 instr=21305 resync=1; 0x5b1000-0x5c1000 instr=23141 resync=3; 0x5c1000-0x5d1000 instr=25173 resync=2; 0x5d1000-0x5e1000 instr=23327 resync=0; 0x5e1000-0x5f1000 instr=21647 resync=2; 0x5f1000-0x601000 instr=22348 resync=3; 0x601000-0x611000 instr=19659 resync=0; 0x611000-0x621000 instr=19899 resync=1; 0x621000-0x631000 instr=23554 resync=2; 0x631000-0x641000 instr=24185 resync=2; 0x641000-0x651000 instr=20996 resync=1; 0x651000-0x661000 instr=23413 resync=1; 0x661000-0x671000 instr=18629 resync=1; 0x671000-0x681000 instr=23272 resync=3; 0x681000-0x691000 instr=21181 resync=2; 0x691000-0x6a1000 instr=22450 resync=1; 0x6a1000-0x6b1000 instr=21340 resync=6; 0x6b1000-0x6c1000 instr=24069 resync=1; 0x6c1000-0x6d1000 instr=26133 resync=2; 0x6d1000-0x6e1000 instr=21430 resync=9; 0x6e1000-0x6f1000 instr=24099 resync=2; 0x6f1000-0x701000 instr=21280 resync=0; 0x701000-0x711000 instr=21278 resync=5; 0x711000-0x721000 instr=21734 resync=12; 0x721000-0x731000 instr=24324 resync=4; 0x731000-0x741000 instr=21032 resync=2; 0x741000-0x751000 instr=22345 resync=1; 0x751000-0x761000 instr=22571 resync=1; 0x761000-0x771000 instr=23589 resync=1; 0x771000-0x781000 instr=22899 resync=2; 0x781000-0x791000 instr=20861 resync=1; 0x791000-0x7a1000 instr=20820 resync=5; 0x7a1000-0x7b1000 instr=22035 resync=5; 0x7b1000-0x7c1000 instr=25316 resync=3; 0x7c1000-0x7d1000 instr=23361 resync=5; 0x7d1000-0x7e1000 instr=24102 resync=2
- Top 30 displacements: 0x8:1715, 0xc:1525, 0x10:1325, 0x84:1130, 0x2c:1109, 0x48:929, 0x4:658, 0x18:367, 0x20:358, 0x480:309, 0x14:273, 0x1b8:272, 0x184:266, 0x1e8:264, 0x78:235, 0x60:234, 0x40:233, 0x24:204, 0x34:201, 0x80:197, 0x124:181, 0x7c:167, 0x5c:166, 0xf8:161, 0x3c8:157, 0x3f8:148, 0x1c8:148, 0x88:147, 0x30:146, 0x1c:142
- disp 0x60 count: 234 ; source registers: eax=88, ecx=35, edx=111
- disp 0x0c count: 1525 ; addresses: 0x402767, 0x40a16d, 0x40a587, 0x40b264, 0x40b7e2, 0x40b90e, 0x40ba42, 0x40bb6e, 0x40bf92, 0x40c0be, 0x40c372, 0x40c49e, 0x40c962, 0x40ca8e, 0x40cdb2, 0x40cede, 0x40d682, 0x40d7ae, 0x40e932, 0x40ea5e, 0x40f002, 0x40f12e, 0x40f722, 0x40f84e, 0x40fcf2, 0x40fe1e, 0x41039e, 0x4103cd, 0x411f63, 0x412907, 0x412929, 0x4136e2, 0x413703, 0x413814, 0x41383b, 0x413e29, 0x416c31, 0x4177c7, 0x41aab8, 0x41df22
- disp 0x5c count: 166 ; addresses: 0x410d89, 0x410dd9, 0x41134a, 0x4114c3, 0x414be7, 0x426b19, 0x432f9b, 0x4330c3, 0x43311c, 0x433199, 0x433211, 0x4334b1, 0x43350a, 0x434905, 0x437b23, 0x437c2d, 0x437d33, 0x43fd05, 0x44c243, 0x45512e, 0x455326, 0x4a374f, 0x4a3766, 0x4a377d, 0x4a3794, 0x4a37a5, 0x4a37b6, 0x4a37c7, 0x4a37d8, 0x4a37e9, 0x4ad94d, 0x4ad9e2, 0x4bade7, 0x4baf96, 0x4bb05b, 0x4bb264, 0x4bb6de, 0x4bb933, 0x4bbf2a, 0x4bca95

## Prior-window table-constant evidence (16 decoded instructions, same chunk)

- Sites with directly observable 0x7e8b38/0x7e8b1c linkage: 0 of 234
- Zero sites with a directly observable table constant in the prior window.
- Evidence kinds: 

## Region writer xrefs (512-byte static locality, not runtime identity)

- Constant-writer sites: 16
- disp 0x60 calls matched to a writer in the same 512-byte region: 0
- Nearest writer examples: 0x4d266e writer=0x4d2565 dist=265; 0x4d23df writer=0x4d255e dist=383; 0x4ce5c6 writer=0x4d088f dist=8905; 0x4cd686 writer=0x4d088f dist=12809; 0x4ccd35 writer=0x4d088f dist=15194; 0x4ccbc7 writer=0x4d088f dist=15560; 0x4c46a5 writer=0x4d088f dist=49642; 0x4c1417 writer=0x4d088f dist=62584; 0x4c1386 writer=0x4d088f dist=62729; 0x4c12bc writer=0x4d088f dist=62931

## Raw dword channel (weak evidence; never a call target)

- Value 0x7e8b38: 8 file hits; installer-like 64-byte windows: 8
  - off=0xd088f va=0x4d088f section=.text installer_like=True
  - off=0xd090b va=0x4d090b section=.text installer_like=True
  - off=0xd0a08 va=0x4d0a08 section=.text installer_like=True
  - off=0xd0cb4 va=0x4d0cb4 section=.text installer_like=True
  - off=0xd0fa7 va=0x4d0fa7 section=.text installer_like=True
  - off=0xd1410 va=0x4d1410 section=.text installer_like=True
  - off=0xd1665 va=0x4d1665 section=.text installer_like=True
  - off=0xd255e va=0x4d255e section=.text installer_like=True
- Value 0x7e8b1c: 8 file hits; installer-like 64-byte windows: 8
  - off=0xd0896 va=0x4d0896 section=.text installer_like=True
  - off=0xd0912 va=0x4d0912 section=.text installer_like=True
  - off=0xd0a0f va=0x4d0a0f section=.text installer_like=True
  - off=0xd0cbb va=0x4d0cbb section=.text installer_like=True
  - off=0xd0fae va=0x4d0fae section=.text installer_like=True
  - off=0xd1417 va=0x4d1417 section=.text installer_like=True
  - off=0xd166c va=0x4d166c section=.text installer_like=True
  - off=0xd2565 va=0x4d2565 section=.text installer_like=True
- First 20 windows are fully recorded in evidence.json with byte heads and imm writes.
- A raw occurrence or an installer-like byte window does not prove runtime identity.

## Bounded detail=True validation

- Targets: 1 (known call plus up to 10 prior-window candidates)
- 0x4d266e found=True call_base=edx call_disp=0x60 const_in_call_source=False const_details=0

## Controls

- positive_known_disp60_call_present: True
- positive_known_mov_edx_edi_in_linear_prior_window: True
- positive_known_mov_edx_edi_in_detail_window: True
- positive_raw_0x7e8b38_table_or_installer_hit: True
- negative_shifted_dword_values: {'plus1': 0, 'plus2': 0, 'deadbeef': 0}
- negative_shifted_dword_values_zero: True
- negative_misaligned_pattern_at_plus1_plus2: 0
- negative_misaligned_pattern_zero: True

## Self-tests

- sha256_is_64_hex: PASS 
- pe_image_base_0x400000: PASS 0x400000
- text_section_nonempty: PASS 4063232
- chunk_size_le_64k: PASS 65536
- chunk_count_ge_1: PASS 62
- total_instructions_positive: PASS 1394300
- hist_sum_equals_call_with_disp: PASS [18082, 18082]
- disp60_list_matches_hist: PASS [234, 234]
- disp0c_list_matches_hist: PASS [1525, 1525]
- disp5c_list_matches_hist: PASS [166, 166]
- raw_0x7e8b38_has_hits: PASS 8
- detail_targets_bounded_le_11: PASS 1
- detail_known_call_found: PASS 
- all_self_tests_will_be_reported_honestly: PASS 

## Verdict

- disp 0x60 sites total: 234 (R487 reported 211, delta +23)
- Directly observable table-constant linkage: 0
- Unresolved by static prior-window evidence: 234
- Same-region writer xrefs: 0 disp 0x60 calls (static locality only)
- Same-table vs unrelated-object: Sites with a directly observed table constant in the prior window support the same-table hypothesis for those call sites only. Sites without such an observation are not evidence of a different table; they are unresolved by static prior-window analysis and remain compatible with unrelated objects or with object pointers established outside the 16-instruction window.
- Requires runtime object identity: Runtime object identity for unresolved call sites, and confirmation that any installer-like 64-byte window actually writes the table pointer into the object used by a given call, require dynamic Win32/DirectDraw injection on win-main; this static card does not start gamemd.exe.
