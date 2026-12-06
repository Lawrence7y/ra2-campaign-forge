# R491 Card A - installer function boundaries and base-register provenance (80 rounds)

Requested budget: 80 rounds. Static-only; gamemd.exe was never started.
One consolidated Python run emitted this summary and evidence.json.

## Identity and mapping

- SHA256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- Size: 4825360 bytes; ImageBase: 0x400000
- Entry RVA: 0x3cd80f
- .text VA=0x401000 RVA=0x1000 VS=0x3df38d raw=0x1000 RS=0x3e0000
- .rdata VA=0x7e1000 RVA=0x3e1000 VS=0x30074 raw=0x3e1000 RS=0x31000
- .data VA=0x812000 RVA=0x412000 VS=0x367be4 raw=0x412000 RS=0x6c000
- .rsrc VA=0xb7a000 RVA=0x77a000 VS=0x18128 raw=0x47e000 RS=0x19000
- .detour VA=0xb93000 RVA=0x793000 VS=0x2718 raw=0x497000 RS=0x3000
- Raw dword counts in .text: 0x7e8b38 = 8 at 0xd088f, 0xd090b, 0xd0a08, 0xd0cb4, 0xd0fa7, 0xd1410, 0xd1665, 0xd255e; 0x7e8b1c = 8 at 0xd0896, 0xd0912, 0xd0a0f, 0xd0cbb, 0xd0fae, 0xd1417, 0xd166c, 0xd2565

## Evidence 1 - baseline verification

- 0x4d088d raw=0xd088d disp0=0x7e8b38@0xd088f disp4=0x7e8b1c@0xd0896 verified=True opcode38=True opcode1c=False
- 0x4d0909 raw=0xd0909 disp0=0x7e8b38@0xd090b disp4=0x7e8b1c@0xd0912 verified=True opcode38=True opcode1c=False
- 0x4d0a06 raw=0xd0a06 disp0=0x7e8b38@0xd0a08 disp4=0x7e8b1c@0xd0a0f verified=True opcode38=True opcode1c=False
- 0x4d0cb2 raw=0xd0cb2 disp0=0x7e8b38@0xd0cb4 disp4=0x7e8b1c@0xd0cbb verified=True opcode38=True opcode1c=False
- 0x4d0fa5 raw=0xd0fa5 disp0=0x7e8b38@0xd0fa7 disp4=0x7e8b1c@0xd0fae verified=True opcode38=True opcode1c=False
- 0x4d140e raw=0xd140e disp0=0x7e8b38@0xd1410 disp4=0x7e8b1c@0xd1417 verified=True opcode38=True opcode1c=False
- 0x4d1663 raw=0xd1663 disp0=0x7e8b38@0xd1665 disp4=0x7e8b1c@0xd166c verified=True opcode38=True opcode1c=False
- 0x4d255c raw=0xd255c disp0=0x7e8b38@0xd255e disp4=0x7e8b1c@0xd2565 verified=True opcode38=True opcode1c=False

## Evidence 2 - backward candidate function starts

Scan depth: 512 bytes. Rule: CC CC CC or 90 90 padding, or after-ret position, or 16-byte alignment, followed by a common prologue (push ebp / mov ebp esp, push ebx/esi/edi, sub esp imm, pushad, push imm8). All plausible candidates are retained.
- site 0x4d088d: 2 candidates
    - 0x4d0860 dist=45 preceding=after_ret_c3 kinds=mov_eax_stack_arg bytes16=8b442404568bf150e853f9f3ff33c0c6
    - 0x4d0730 dist=349 preceding=nop_padding kinds=mov_reg_imm32 bytes16=b880000000c705583d8b0000000000a3
- site 0x4d0909: 3 candidates
    - 0x4d08b0 dist=89 preceding=nop_padding kinds=push_esi bytes16=568bf1e8b8f8f3ff83c9ff33c0894e24
    - 0x4d0860 dist=169 preceding=after_ret_c3 kinds=mov_eax_stack_arg bytes16=8b442404568bf150e853f9f3ff33c0c6
    - 0x4d0730 dist=473 preceding=nop_padding kinds=mov_reg_imm32 bytes16=b880000000c705583d8b0000000000a3
- site 0x4d0a06: 4 candidates
    - 0x4d097f dist=135 preceding=nop_padding kinds=sub_esp_imm8 bytes16=9083ec30535556578bf1e8e2f7f3ff8b
    - 0x4d0950 dist=182 preceding=aligned_no_padding kinds=mov_reg_imm32 bytes16=b9103d8b0052ff500884c074188b0d20
    - 0x4d08b0 dist=342 preceding=nop_padding kinds=push_esi bytes16=568bf1e8b8f8f3ff83c9ff33c0894e24
    - 0x4d0860 dist=422 preceding=after_ret_c3 kinds=mov_eax_stack_arg bytes16=8b442404568bf150e853f9f3ff33c0c6
- site 0x4d0cb2: 2 candidates
    - 0x4d0c90 dist=34 preceding=aligned_no_padding kinds=push_esi bytes16=5658e819210000c74500a08b7e00c745
    - 0x4d0c3f dist=115 preceding=nop_padding kinds=sub_esp_imm8 bytes16=9083ec24535556578bf1e822f5f3ff8b
- site 0x4d0fa5: 2 candidates
    - 0x4d0eef dist=182 preceding=nop_padding kinds=sub_esp_imm8 bytes16=9083ec40535556578bf9e872f2f3ff8b
    - 0x4d0df0 dist=437 preceding=aligned_no_padding kinds=mov_reg_imm32 bytes16=bfc98d1401c1e2092bc28b15c43c8b00
- site 0x4d140e: 3 candidates
    - 0x4d1310 dist=254 preceding=aligned_no_padding kinds=push_imm8 bytes16=6a008d774083ec108bc68bcc8b108911
    - 0x4d1280 dist=398 preceding=aligned_no_padding kinds=push_ebx bytes16=5304896b0889430c8b5c24108b91b402
    - 0x4d1240 dist=462 preceding=aligned_no_padding kinds=mov_eax_stack_arg bytes16=8b44242c8d1c283bd97d052bcd418bc1
- site 0x4d1663: 1 candidates
    - 0x4d164f dist=20 preceding=nop_padding kinds=sub_esp_imm8 bytes16=9083ec0c535556578bf98d44241050b9
- site 0x4d255c: 4 candidates
    - 0x4d2520 dist=60 preceding=aligned_no_padding kinds=push_edi bytes16=57e85adef3ff33ed3bc50f8c49020000
    - 0x4d250f dist=77 preceding=nop_padding kinds=sub_esp_imm8 bytes16=9083ec14538b5c24205556578b7c2428
    - 0x4d24a0 dist=188 preceding=nop_padding kinds=mov_eax_stack_arg bytes16=8b44240c538b5c240855568b74241457
    - 0x4d236f dist=493 preceding=nop_padding kinds=sub_esp_imm8 bytes16=9083ec1ca1203d8b005633f685c08974

Selected starts:
- 0x4d088d -> 0x4d0860 (nearest_viable_candidate)
- 0x4d0909 -> 0x4d08b0 (nearest_viable_candidate)
- 0x4d0a06 -> 0x4d097f (nearest_viable_candidate)
- 0x4d0cb2 -> 0x4d0c90 (nearest_viable_candidate)
- 0x4d0fa5 -> 0x4d0eef (nearest_viable_candidate)
- 0x4d140e -> 0x4d1310 (nearest_viable_candidate)
- 0x4d1663 -> 0x4d164f (nearest_viable_candidate)
- 0x4d255c -> 0x4d2520 (nearest_viable_candidate)

## Evidence 3 - detail windows and provenance

- site 0x4d088d start 0x4d0860 insns=120 stop=cap_120 base=esi provenance=function_argument_ecx reason=mov esi, ecx
    immediate dword writes disp0/4/8: 0x4d088d:0x7e8b38@disp0, 0x4d0893:0x7e8b1c@disp4, 0x4d089a:0x7e8b14@disp8, 0x4d0909:0x7e8b38@disp0, 0x4d090f:0x7e8b1c@disp4, 0x4d0916:0x7e8b14@disp8
    writes to base before site: 0x4d086f mov byte ptr [esi + 0x68], 1, 0x4d0873 mov dword ptr [esi + 0x60], eax, 0x4d0876 mov dword ptr [esi + 0x64], eax, 0x4d0879 mov byte ptr [esi + 0x69], al, 0x4d087c mov dword ptr [esi + 0x5c], 0x7e8ba0, 0x4d0883 mov dword ptr [esi + 0x70], 0xa, 0x4d088a mov dword ptr [esi + 0x6c], eax
- site 0x4d0909 start 0x4d08b0 insns=120 stop=cap_120 base=esi provenance=function_argument_ecx reason=mov esi, ecx
    immediate dword writes disp0/4/8: 0x4d0909:0x7e8b38@disp0, 0x4d090f:0x7e8b1c@disp4, 0x4d0916:0x7e8b14@disp8, 0x4d0a06:0x7e8b38@disp0, 0x4d0a0c:0x7e8b1c@disp4, 0x4d0a13:0x7e8b14@disp8
    writes to base before site: 0x4d08bd mov dword ptr [esi + 0x24], ecx, 0x4d08c0 mov dword ptr [esi + 0x28], eax, 0x4d08c3 mov dword ptr [esi + 0x2c], eax, 0x4d08c6 mov dword ptr [esi + 0x30], eax, 0x4d08c9 mov dword ptr [esi + 0x34], eax, 0x4d08cc mov dword ptr [esi + 0x38], eax, 0x4d08cf mov dword ptr [esi + 0x3c], eax, 0x4d08d2 mov dword ptr [esi + 0x40], eax
- site 0x4d0a06 start 0x4d097f insns=120 stop=cap_120 base=esi provenance=function_argument_ecx reason=mov esi, ecx
    immediate dword writes disp0/4/8: 0x4d0a06:0x7e8b38@disp0, 0x4d0a0c:0x7e8b1c@disp4, 0x4d0a13:0x7e8b14@disp8
    writes to base before site: 0x4d099e mov dword ptr [esi + 0x24], eax, 0x4d09a1 mov dword ptr [esi + 0x28], ebx, 0x4d09a4 mov dword ptr [esi + 0x2c], ecx, 0x4d09a7 mov dword ptr [esi + 0x30], 0x14, 0x4d09da mov dword ptr [esi + 0x50], eax, 0x4d09dd mov dword ptr [esi + 0x54], 0xffffffff, 0x4d09e4 mov dword ptr [esi + 0x58], ebx, 0x4d0a02 mov byte ptr [esi + 0x74], 1
- site 0x4d0cb2 start 0x4d0c90 insns=120 stop=cap_120 base=esi provenance=unresolved reason=no_register_write_before_site
    immediate dword writes disp0/4/8: 0x4d0cb2:0x7e8b38@disp0, 0x4d0cb8:0x7e8b1c@disp4, 0x4d0cbf:0x7e8b14@disp8
    writes to base before site: 0x4d0cae mov byte ptr [esi + 0x74], 1
- site 0x4d0fa5 start 0x4d0eef insns=120 stop=cap_120 base=edi provenance=function_argument_ecx reason=mov edi, ecx
    immediate dword writes disp0/4/8: 0x4d0fa5:0x7e8b38@disp0, 0x4d0fab:0x7e8b1c@disp4, 0x4d0fb2:0x7e8b14@disp8
    writes to base before site: 0x4d0f02 mov dword ptr [edi + 0x24], 0xffffffff, 0x4d0f12 mov dword ptr [edi + 0x2c], 0, 0x4d0f19 mov dword ptr [edi + 0x28], eax, 0x4d0f24 mov dword ptr [edi + 0x30], 6, 0x4d0f6a mov dword ptr [edi + 0x50], ecx, 0x4d0f73 mov dword ptr [edi + 0x54], 0xffffffff, 0x4d0f7a mov dword ptr [edi + 0x58], 0, 0x4d0fa2 mov byte ptr [edi + 0x74], dl
- site 0x4d140e start 0x4d1310 insns=120 stop=cap_120 base=esi provenance=function_argument_ecx reason=mov esi, ecx
    immediate dword writes disp0/4/8: 0x4d140e:0x7e8b38@disp0, 0x4d1414:0x7e8b1c@disp4, 0x4d141b:0x7e8b14@disp8
    writes to base before site: 0x4d1349 mov ecx, dword ptr [esi], 0x4d134d mov dword ptr [esi], ecx, 0x4d1384 mov dword ptr [esi + 0x24], 0xffffffff, 0x4d138b mov dword ptr [esi + 0x28], ebp, 0x4d1394 mov dword ptr [esi + 0x2c], ebp, 0x4d1399 mov dword ptr [esi + 0x30], 0x24, 0x4d13e4 mov dword ptr [esi + 0x50], edx, 0x4d13e7 mov dword ptr [esi + 0x54], 0xffffffff
- site 0x4d1663 start 0x4d164f insns=120 stop=cap_120 base=edi provenance=function_argument_ecx reason=mov edi, ecx
    immediate dword writes disp0/4/8: 0x4d1663:0x7e8b38@disp0, 0x4d1669:0x7e8b1c@disp4, 0x4d1670:0x7e8b14@disp8
    writes to base before site: none
- site 0x4d255c start 0x4d2520 insns=120 stop=cap_120 base=edi provenance=unresolved reason=no_register_write_before_site
    immediate dword writes disp0/4/8: 0x4d255c:0x7e8b38@disp0, 0x4d2562:0x7e8b1c@disp4, 0x4d2569:0x7e8b14@disp8
    writes to base before site: none

## Evidence 4a - direct callers of selected starts

- chunk=65536 overlap=15 windows=63 instructions_sum=1161735 decode_gap_windows=0
- start 0x4d0860 site 0x4d088d callers=0 examples=
- start 0x4d0730 site 0x4d088d callers=0 examples=
- start 0x4d08b0 site 0x4d0909 callers=1 examples=0x6c5fcc
- start 0x4d097f site 0x4d0a06 callers=0 examples=
- start 0x4d0950 site 0x4d0a06 callers=0 examples=
- start 0x4d0c90 site 0x4d0cb2 callers=0 examples=
- start 0x4d0c3f site 0x4d0cb2 callers=0 examples=
- start 0x4d0eef site 0x4d0fa5 callers=0 examples=
- start 0x4d0df0 site 0x4d0fa5 callers=0 examples=
- start 0x4d1310 site 0x4d140e callers=0 examples=
- start 0x4d1280 site 0x4d140e callers=0 examples=
- start 0x4d1240 site 0x4d140e callers=0 examples=
- start 0x4d164f site 0x4d1663 callers=0 examples=
- start 0x4d2520 site 0x4d255c callers=0 examples=
- start 0x4d250f site 0x4d255c callers=0 examples=
- start 0x4d24a0 site 0x4d255c callers=0 examples=
- start 0x4d236f site 0x4d255c callers=0 examples=

## Evidence 4b - calls within 256 bytes before each installer

- site 0x4d088d calls=4
    - 0x4d07c4 0x7c8b3d eax_to_esi_edi=False
    - 0x4d0810 0x7c978a eax_to_esi_edi=False
    - 0x4d083c 0x7c8b3d eax_to_esi_edi=False
    - 0x4d0868 0x4101c0 eax_to_esi_edi=False
- site 0x4d0909 calls=4
    - 0x4d0810 0x7c978a eax_to_esi_edi=False
    - 0x4d083c 0x7c8b3d eax_to_esi_edi=False
    - 0x4d0868 0x4101c0 eax_to_esi_edi=False
    - 0x4d08b3 0x410170 eax_to_esi_edi=False
- site 0x4d0a06 calls=4
    - 0x4d0956 dword ptr [eax + 8] eax_to_esi_edi=False
    - 0x4d0989 0x410170 eax_to_esi_edi=False
    - 0x4d09c7 0x565730 eax_to_esi_edi=False
    - 0x4d09e7 0x4d2db0 eax_to_esi_edi=False
- site 0x4d0cb2 calls=4
    - 0x4d0bf0 0x4d2e40 eax_to_esi_edi=False
    - 0x4d0c49 0x410170 eax_to_esi_edi=False
    - 0x4d0c6e 0x565730 eax_to_esi_edi=False
    - 0x4d0c92 0x4d2db0 eax_to_esi_edi=False
- site 0x4d0fa5 calls=3
    - 0x4d0ef9 0x410170 eax_to_esi_edi=False
    - 0x4d0f5b 0x565730 eax_to_esi_edi=False
    - 0x4d0f81 0x4d2db0 eax_to_esi_edi=False
- site 0x4d140e calls=0
- site 0x4d1663 calls=2
    - 0x4d159d 0x7c8e17 eax_to_esi_edi=False
    - 0x4d15ec 0x7c8b3d eax_to_esi_edi=False
- site 0x4d255c calls=7
    - 0x4d245e 0x565730 eax_to_esi_edi=False
    - 0x4d24b3 0x410320 eax_to_esi_edi=False
    - 0x4d24cf dword ptr [edx + 0x10] eax_to_esi_edi=False
    - 0x4d24ef dword ptr [ecx + 0x10] eax_to_esi_edi=False
    - 0x4d2521 0x410380 eax_to_esi_edi=False
    - 0x4d253b 0x4101c0 eax_to_esi_edi=False
    - 0x4d2547 0x4d2db0 eax_to_esi_edi=False

## Evidence 5 - consolidation

- distinct selected bodies: 8
- start 0x4d0860 sites=0x4d088d callers=0 provenance=function_argument_ecx
- start 0x4d08b0 sites=0x4d0909 callers=1 provenance=function_argument_ecx
- start 0x4d097f sites=0x4d0a06 callers=0 provenance=function_argument_ecx
- start 0x4d0c90 sites=0x4d0cb2 callers=0 provenance=function_argument_ecx
- start 0x4d0eef sites=0x4d0fa5 callers=0 provenance=function_argument_ecx
- start 0x4d1310 sites=0x4d140e callers=0 provenance=function_argument_ecx
- start 0x4d164f sites=0x4d1663 callers=0 provenance=function_argument_ecx
- start 0x4d2520 sites=0x4d255c callers=0 provenance=callee_saved_loaded_from_stack

## Controls and self-tests

- positive control writes observed: True
- negative shift +1 matches: 0
- negative shift +2 matches: 0
- negative deadbeef matches: 0
- all negative controls pass: True
- self-tests: 12/12 pass=True
    - sha256_matches_R490_independent_read: True
    - size_matches_R490: True
    - imagebase_is_0x400000: True
    - text_section_present: True
    - text_raw_file_bounds: True
    - eight_baseline_sites_verified: True
    - raw_count_0x7e8b38_is_8: True
    - raw_count_0x7e8b1c_is_8: True
    - positive_control_eight_writes: True
    - all_negative_controls_zero: True
    - cluster_count_equals_selected_body_count: True
    - all_sites_clustered: True

## Verdict

Static bytes verify all eight installer sites, each carrying the exact 0x7e8b38 and 0x7e8b1c immediate dwords at disp 0 and disp 4, and each sitting in a distinct selected function window with its own candidate prologue boundary and base register. That supports the structural part of the eight-constructors hypothesis: eight separate code bodies with independent installer writes. The caller-scan and provenance classes describe how each base register is obtained statically. What static bytes cannot decide is whether the eight constructed objects are eight distinct runtime instances of eight distinct classes or several entries of one class dispatch table: object identity, allocation lifetime and virtual-table rebinding require runtime observation. No runtime identity claim is made.
