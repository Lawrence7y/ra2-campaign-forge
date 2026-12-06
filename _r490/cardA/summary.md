# R490 Card A cross-function installer-base dataflow - 80 rounds requested

## Identity and mappings
Game exe sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
File size: 4825360
ImageBase: 0x400000
Sections: .text VA 0x401000 raw 0x1000, .rdata VA 0x7e1000 raw 0x3e1000, .data VA 0x812000 raw 0x412000, .rsrc VA 0xb7a000 raw 0x47e000, .detour VA 0xb93000 raw 0x497000
Text VA range measured: 0x401000 to 0x7e1000
Text raw range measured: 0x1000 to 0x3e1000

## R489 baseline and independent raw counts
Baseline installer writer VAs: 0x4d088d, 0x4d0909, 0x4d0a06, 0x4d0cb2, 0x4d0fa5, 0x4d140e, 0x4d1663, 0x4d255c
Baseline base registers by site: 0x4d088d esi, 0x4d0909 esi, 0x4d0a06 esi, 0x4d0cb2 esi, 0x4d0fa5 edi, 0x4d140e esi, 0x4d1663 edi, 0x4d255c edi
Raw count 0x7e8b38: 8 at 0xd088f, 0xd090b, 0xd0a08, 0xd0cb4, 0xd0fa7, 0xd1410, 0xd1665, 0xd255e
Raw count 0x7e8b1c: 8 at 0xd0896, 0xd0912, 0xd0a0f, 0xd0cbb, 0xd0fae, 0xd1417, 0xd166c, 0xd2565
Baseline sites verified: 8 of 8

## Full .text lite scan
Chunk size: 65536 bytes; overlap: 15 bytes; step: 65521 bytes.
Overlapping windows: 63
Instruction counts summed over windows: 1394470
Raw-pattern instruction hits counted over windows: 16
Unique instruction sites carrying a target dword in raw bytes: 16
  0x4d088d mov dword ptr [esi], 0x7e8b38 chunk 12 constants 0x7e8b38
  0x4d0893 mov dword ptr [esi + 4], 0x7e8b1c chunk 12 constants 0x7e8b1c
  0x4d0909 mov dword ptr [esi], 0x7e8b38 chunk 12 constants 0x7e8b38
  0x4d090f mov dword ptr [esi + 4], 0x7e8b1c chunk 12 constants 0x7e8b1c
  0x4d0a06 mov dword ptr [esi], 0x7e8b38 chunk 12 constants 0x7e8b38
  0x4d0a0c mov dword ptr [esi + 4], 0x7e8b1c chunk 12 constants 0x7e8b1c
  0x4d0cb2 mov dword ptr [esi], 0x7e8b38 chunk 12 constants 0x7e8b38
  0x4d0cb8 mov dword ptr [esi + 4], 0x7e8b1c chunk 12 constants 0x7e8b1c
  0x4d0fa5 mov dword ptr [edi], 0x7e8b38 chunk 12 constants 0x7e8b38
  0x4d0fab mov dword ptr [edi + 4], 0x7e8b1c chunk 12 constants 0x7e8b1c
  0x4d140e mov dword ptr [esi], 0x7e8b38 chunk 13 constants 0x7e8b38
  0x4d1414 mov dword ptr [esi + 4], 0x7e8b1c chunk 13 constants 0x7e8b1c
  0x4d1663 mov dword ptr [edi], 0x7e8b38 chunk 13 constants 0x7e8b38
  0x4d1669 mov dword ptr [edi + 4], 0x7e8b1c chunk 13 constants 0x7e8b1c
  0x4d255c mov dword ptr [edi], 0x7e8b38 chunk 13 constants 0x7e8b38
  0x4d2562 mov dword ptr [edi + 4], 0x7e8b1c chunk 13 constants 0x7e8b1c
Raw hit VAs covered by lite instructions: 16 of 16
Decode gap records: 238

## Detail-window candidates
Candidate entries: 32
Unique candidate VAs: 32
Clusters after proximity dedupe at 16 bytes: 8
  cluster 0 center 0x4d0893 candidates 0x4d088d, 0x4d088f, 0x4d0893, 0x4d0896 both_adjacent True bases esi
  cluster 1 center 0x4d090f candidates 0x4d0909, 0x4d090b, 0x4d090f, 0x4d0912 both_adjacent True bases esi
  cluster 2 center 0x4d0a0c candidates 0x4d0a06, 0x4d0a08, 0x4d0a0c, 0x4d0a0f both_adjacent True bases esi
  cluster 3 center 0x4d0cb8 candidates 0x4d0cb2, 0x4d0cb4, 0x4d0cb8, 0x4d0cbb both_adjacent True bases esi
  cluster 4 center 0x4d0fab candidates 0x4d0fa5, 0x4d0fa7, 0x4d0fab, 0x4d0fae both_adjacent True bases edi
  cluster 5 center 0x4d1414 candidates 0x4d140e, 0x4d1410, 0x4d1414, 0x4d1417 both_adjacent True bases esi
  cluster 6 center 0x4d1669 candidates 0x4d1663, 0x4d1665, 0x4d1669, 0x4d166c both_adjacent True bases edi
  cluster 7 center 0x4d2562 candidates 0x4d255c, 0x4d255e, 0x4d2562, 0x4d2565 both_adjacent True bases edi

## Installer function windows
  site 0x4d088d boundary 0x4d0860 kinds post_padding_or_ret, post_padding_mov_stack_push accepted True insns 20 stop ret
    object_base esi only_two_disp04 True
    writes_to_base 0x4d086f mov byte ptr [esi + 0x68], 1, 0x4d0873 mov dword ptr [esi + 0x60], eax, 0x4d0876 mov dword ptr [esi + 0x64], eax, 0x4d0879 mov byte ptr [esi + 0x69], al, 0x4d087c mov dword ptr [esi + 0x5c], 0x7e8ba0, 0x4d0883 mov dword ptr [esi + 0x70], 0xa, 0x4d088a mov dword ptr [esi + 0x6c], eax, 0x4d088d mov dword ptr [esi], 0x7e8b38, 0x4d0893 mov dword ptr [esi + 4], 0x7e8b1c, 0x4d089a mov dword ptr [esi + 8], 0x7e8b14, 0x4d08a1 mov dword ptr [esi + 0xc], 0x7e8b0c
  site 0x4d0909 boundary 0x4d08b0 kinds post_padding_simple_push, ret_c2_padding accepted True insns 59 stop ret
    object_base esi only_two_disp04 True
    writes_to_base 0x4d08bd mov dword ptr [esi + 0x24], ecx, 0x4d08c0 mov dword ptr [esi + 0x28], eax, 0x4d08c3 mov dword ptr [esi + 0x2c], eax, 0x4d08c6 mov dword ptr [esi + 0x30], eax, 0x4d08c9 mov dword ptr [esi + 0x34], eax, 0x4d08cc mov dword ptr [esi + 0x38], eax, 0x4d08cf mov dword ptr [esi + 0x3c], eax, 0x4d08d2 mov dword ptr [esi + 0x40], eax, 0x4d08d5 mov dword ptr [esi + 0x44], eax, 0x4d08d8 mov dword ptr [esi + 0x48], eax, 0x4d08db mov dword ptr [esi + 0x4c], eax, 0x4d08de mov dword ptr [esi + 0x54], ecx, 0x4d08e3 mov dword ptr [esi + 0x50], eax, 0x4d08e6 mov dword ptr [esi + 0x58], eax, 0x4d08e9 mov dword ptr [esi + 0x60], eax, 0x4d08ec mov dword ptr [esi + 0x64], eax, 0x4d08ef mov byte ptr [esi + 0x68], cl, 0x4d08f2 mov byte ptr [esi + 0x69], al, 0x4d08f5 mov dword ptr [esi + 0x5c], 0x7e8ba0, 0x4d08fc mov dword ptr [esi + 0x70], 0xa, 0x4d0903 mov dword ptr [esi + 0x6c], eax, 0x4d0906 mov byte ptr [esi + 0x74], cl, 0x4d0909 mov dword ptr [esi], 0x7e8b38, 0x4d090f mov dword ptr [esi + 4], 0x7e8b1c, 0x4d0916 mov dword ptr [esi + 8], 0x7e8b14, 0x4d091d mov dword ptr [esi + 0xc], 0x7e8b0c
  site 0x4d0a06 boundary 0x4d0980 kinds prologue_sub_esp, ret_c3_padding accepted True insns 80 stop cap
    object_base esi only_two_disp04 True
    writes_to_base 0x4d099e mov dword ptr [esi + 0x24], eax, 0x4d09a1 mov dword ptr [esi + 0x28], ebx, 0x4d09a4 mov dword ptr [esi + 0x2c], ecx, 0x4d09a7 mov dword ptr [esi + 0x30], 0x14, 0x4d09da mov dword ptr [esi + 0x50], eax, 0x4d09dd mov dword ptr [esi + 0x54], 0xffffffff, 0x4d09e4 mov dword ptr [esi + 0x58], ebx, 0x4d0a02 mov byte ptr [esi + 0x74], 1, 0x4d0a06 mov dword ptr [esi], 0x7e8b38, 0x4d0a0c mov dword ptr [esi + 4], 0x7e8b1c, 0x4d0a13 mov dword ptr [esi + 8], 0x7e8b14, 0x4d0a1a mov dword ptr [esi + 0xc], 0x7e8b0c
  site 0x4d0cb2 boundary 0x4d0c40 kinds prologue_sub_esp, ret_c2_padding accepted True insns 80 stop cap
    object_base esi only_two_disp04 True
    writes_to_base 0x4d0c5a mov dword ptr [esi + 0x24], 0xffffffff, 0x4d0c61 mov dword ptr [esi + 0x28], ebx, 0x4d0c64 mov dword ptr [esi + 0x2c], ebx, 0x4d0c67 mov dword ptr [esi + 0x30], 0x1d, 0x4d0c85 mov dword ptr [esi + 0x54], ecx, 0x4d0c8c mov dword ptr [esi + 0x50], eax, 0x4d0c8f mov dword ptr [esi + 0x58], edx, 0x4d0cae mov byte ptr [esi + 0x74], 1, 0x4d0cb2 mov dword ptr [esi], 0x7e8b38, 0x4d0cb8 mov dword ptr [esi + 4], 0x7e8b1c, 0x4d0cbf mov dword ptr [esi + 8], 0x7e8b14, 0x4d0cc6 mov dword ptr [esi + 0xc], 0x7e8b0c
  site 0x4d0fa5 boundary 0x4d0ef0 kinds prologue_sub_esp, ret_c2_padding accepted True insns 80 stop cap
    object_base edi only_two_disp04 True
    writes_to_base 0x4d0f02 mov dword ptr [edi + 0x24], 0xffffffff, 0x4d0f12 mov dword ptr [edi + 0x2c], 0, 0x4d0f19 mov dword ptr [edi + 0x28], eax, 0x4d0f24 mov dword ptr [edi + 0x30], 6, 0x4d0f6a mov dword ptr [edi + 0x50], ecx, 0x4d0f73 mov dword ptr [edi + 0x54], 0xffffffff, 0x4d0f7a mov dword ptr [edi + 0x58], 0, 0x4d0fa2 mov byte ptr [edi + 0x74], dl, 0x4d0fa5 mov dword ptr [edi], 0x7e8b38, 0x4d0fab mov dword ptr [edi + 4], 0x7e8b1c, 0x4d0fb2 mov dword ptr [edi + 8], 0x7e8b14, 0x4d0fb9 mov dword ptr [edi + 0xc], 0x7e8b0c
  site 0x4d140e boundary 0x4d1370 kinds prologue_sub_esp, ret_c2_padding accepted True insns 80 stop cap
    object_base esi only_two_disp04 True
    writes_to_base 0x4d1384 mov dword ptr [esi + 0x24], 0xffffffff, 0x4d138b mov dword ptr [esi + 0x28], ebp, 0x4d1394 mov dword ptr [esi + 0x2c], ebp, 0x4d1399 mov dword ptr [esi + 0x30], 0x24, 0x4d13e4 mov dword ptr [esi + 0x50], edx, 0x4d13e7 mov dword ptr [esi + 0x54], 0xffffffff, 0x4d13ee mov dword ptr [esi + 0x58], ebp, 0x4d140a mov byte ptr [esi + 0x74], 1, 0x4d140e mov dword ptr [esi], 0x7e8b38, 0x4d1414 mov dword ptr [esi + 4], 0x7e8b1c, 0x4d141b mov dword ptr [esi + 8], 0x7e8b14, 0x4d1422 mov dword ptr [esi + 0xc], 0x7e8b0c, 0x4d1473 mov dword ptr [esi + 0x44], edx
  site 0x4d1663 boundary 0x4d1650 kinds prologue_sub_esp, ret_c2_padding accepted True insns 80 stop cap
    object_base edi only_two_disp04 True
    writes_to_base 0x4d1663 mov dword ptr [edi], 0x7e8b38, 0x4d1669 mov dword ptr [edi + 4], 0x7e8b1c, 0x4d1670 mov dword ptr [edi + 8], 0x7e8b14, 0x4d1677 mov dword ptr [edi + 0xc], 0x7e8b0c
  site 0x4d255c boundary 0x4d2510 kinds prologue_sub_esp, ret_c2_padding accepted True insns 80 stop cap
    object_base edi only_two_disp04 True
    writes_to_base 0x4d255c mov dword ptr [edi], 0x7e8b38, 0x4d2562 mov dword ptr [edi + 4], 0x7e8b1c, 0x4d2569 mov dword ptr [edi + 8], 0x7e8b14, 0x4d2570 mov dword ptr [edi + 0xc], 0x7e8b0c

## Controls
  positive 0x4d255e expect 0x7e8b38 pass True observed mov dword ptr [edi], 0x7e8b38
  positive 0x4d2565 expect 0x7e8b1c pass True observed mov dword ptr [edi + 4], 0x7e8b1c
  negative installer addresses: 16
  shift_plus1 matches: 0
  shift_plus2 matches: 0
  deadbeef at installer offsets: 0
  deadbeef whole file: 0

## Verdict
Distinct physical sites writing both constants to adjacent disp 0 and 4: 8
Site addresses: 0x4d088d, 0x4d0909, 0x4d0a06, 0x4d0cb2, 0x4d0fa5, 0x4d140e, 0x4d1663, 0x4d255c
Second-writer sites outside the eight installers: 0
Observed base registers: edi, esi
Base registers outside the R489 set: none
Installer-only initialization supported: True
Shared interface-layout builder supported by a second writer family: False
Undecidable without runtime object identity: Whether the eight writer sites initialize one runtime object, eight distinct objects, or several objects of the same class.
Undecidable without runtime object identity: Whether later mov reg,[base+0 or +4] loads consume one of these exact objects rather than a different object with an identical adjacent-slot layout.
Undecidable without runtime object identity: Whether an object base was allocated or aliased through a helper outside the bounded backward function window.

## Self tests
Total: 24 passed: 24 failed: 0
  sha256_independent: PASS
  image_base_0x400000: PASS
  text_section_present: PASS
  raw_count_T32_8: PASS
  raw_count_T25_8: PASS
  baseline_eight_sites_verified: PASS
  lite_scan_chunk_size: PASS
  lite_scan_hits_present: PASS
  lite_hits_in_text: PASS
  raw_hits_covered_by_lite: PASS
  candidate_clusters_disassembled: PASS
  all_eight_boundaries_accepted: PASS
  all_eight_table_ptrs_only_disp04: PASS
  observed_bases_match_baseline: PASS
  positive_control_0x4d255e: PASS
  positive_control_0x4d2565: PASS
  negative_shift_plus1_zero: PASS
  negative_shift_plus2_zero: PASS
  negative_deadbeef_at_installers_zero: PASS
  negative_deadbeef_whole_file_zero: PASS
  distinct_sites_eight: PASS
  distinct_sites_equal_baseline: PASS
  no_second_writer_family: PASS
  no_other_base_register: PASS
