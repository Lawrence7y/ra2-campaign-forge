# R492 Card A - installer call graph and ret-chain forensics (80 rounds)

Static-only t628 run. gamemd.exe was never started. One consolidated Python run emitted every number below, evidence.json and this summary. Full-range decode used disasm_lite in 64 KiB chunks; detail=True was used only on short selected windows and the 128-byte edi trace.

## Identity and file read

- sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- size: 4825360 bytes
- imagebase: 0x400000
- entry_rva: 0x3cd80f
- section .text va=0x401000 rva=0x1000 virtual_size=0x3df38d raw_ptr=0x1000 raw_size=0x3e0000
- section .rdata va=0x7e1000 rva=0x3e1000 virtual_size=0x30074 raw_ptr=0x3e1000 raw_size=0x31000
- section .data va=0x812000 rva=0x412000 virtual_size=0x367be4 raw_ptr=0x412000 raw_size=0x6c000
- section .rsrc va=0xb7a000 rva=0x77a000 virtual_size=0x18128 raw_ptr=0x47e000 raw_size=0x19000
- section .detour va=0xb93000 rva=0x793000 virtual_size=0x2718 raw_ptr=0x497000 raw_size=0x3000

## Baseline installer bytes

- site 0x4d088d raw=0xd088d bytes16=c7 06 38 8b 7e 00 c7 46 04 1c 8b 7e 00 c7 46 08 disp0=0x7e8b38 at 0x4d088f, disp4=0x7e8b1c at 0x4d0896, opcode38=True, opcode1c=True, verified=True, base=esi
- site 0x4d0909 raw=0xd0909 bytes16=c7 06 38 8b 7e 00 c7 46 04 1c 8b 7e 00 c7 46 08 disp0=0x7e8b38 at 0x4d090b, disp4=0x7e8b1c at 0x4d0912, opcode38=True, opcode1c=True, verified=True, base=esi
- site 0x4d0a06 raw=0xd0a06 bytes16=c7 06 38 8b 7e 00 c7 46 04 1c 8b 7e 00 c7 46 08 disp0=0x7e8b38 at 0x4d0a08, disp4=0x7e8b1c at 0x4d0a0f, opcode38=True, opcode1c=True, verified=True, base=esi
- site 0x4d0cb2 raw=0xd0cb2 bytes16=c7 06 38 8b 7e 00 c7 46 04 1c 8b 7e 00 c7 46 08 disp0=0x7e8b38 at 0x4d0cb4, disp4=0x7e8b1c at 0x4d0cbb, opcode38=True, opcode1c=True, verified=True, base=esi
- site 0x4d0fa5 raw=0xd0fa5 bytes16=c7 07 38 8b 7e 00 c7 47 04 1c 8b 7e 00 c7 47 08 disp0=0x7e8b38 at 0x4d0fa7, disp4=0x7e8b1c at 0x4d0fae, opcode38=True, opcode1c=True, verified=True, base=edi
- site 0x4d140e raw=0xd140e bytes16=c7 06 38 8b 7e 00 c7 46 04 1c 8b 7e 00 c7 46 08 disp0=0x7e8b38 at 0x4d1410, disp4=0x7e8b1c at 0x4d1417, opcode38=True, opcode1c=True, verified=True, base=esi
- site 0x4d1663 raw=0xd1663 bytes16=c7 07 38 8b 7e 00 c7 47 04 1c 8b 7e 00 c7 47 08 disp0=0x7e8b38 at 0x4d1665, disp4=0x7e8b1c at 0x4d166c, opcode38=True, opcode1c=True, verified=True, base=edi
- site 0x4d255c raw=0xd255c bytes16=c7 07 38 8b 7e 00 c7 47 04 1c 8b 7e 00 c7 47 08 disp0=0x7e8b38 at 0x4d255e, disp4=0x7e8b1c at 0x4d2565, opcode38=True, opcode1c=True, verified=True, base=edi

positive writes verified: 8/16 site-constant pairs. Negative controls: shift+1=0, shift+2=0, last-byte-01=0, deadbeef=0.

## Ret chain from 0x4d0730 to 0x4d2a00

bytes=8912, lite instructions=2842, decoded bytes=8912, ret rows=32.

ret_va | opcode | next8 | nop_run | int3_run | fill | next_entry | prologue_kinds | mark
--- | --- | --- | ---: | ---: | ---: | --- | --- | ---
0x4d0749 | c3 | 90 90 90 90 90 90 33 c0 | 6 | 0 | 6 | none | none | nop_fill
0x4d078c | c3 | 90 90 90 8a 0d d5 3c 8b | 3 | 0 | 3 | none | none | nop_fill
0x4d07e7 | c3 | 90 90 90 90 90 90 90 90 | 8 | 0 | 8 | none | none | nop_fill
0x4d0816 | c3 | 90 90 90 90 90 90 90 90 | 8 | 0 | 8 | none | none | nop_fill
0x4d085f | c3 | 8b 44 24 04 56 8b f1 50 | 0 | 0 | 0 | 0x4d0860 | mov_reg_stack_arg | no_fill
0x4d08ab | c2 04 00 | 90 90 56 8b f1 e8 b8 f8 | 2 | 0 | 2 | 0x4d08b0 | push_esi | nop_fill
0x4d0978 | c3 | 90 90 90 90 90 90 90 83 | 7 | 0 | 7 | 0x4d0980 | sub_esp_imm8 | nop_fill
0x4d0c31 | c2 0c 00 | 90 90 90 90 90 90 90 90 | 8 | 0 | 8 | none | none | nop_fill
0x4d0eea | c2 0c 00 | 90 90 90 83 ec 40 53 55 | 3 | 0 | 3 | 0x4d0ef0 | sub_esp_imm8 | nop_fill
0x4d136b | c2 08 00 | 90 90 83 ec 10 53 55 56 | 2 | 0 | 2 | 0x4d1370 | sub_esp_imm8 | nop_fill
0x4d1648 | c2 04 00 | 90 90 90 90 90 83 ec 0c | 5 | 0 | 5 | 0x4d1650 | sub_esp_imm8 | nop_fill
0x4d1885 | c3 | 90 90 90 90 90 90 90 90 | 8 | 0 | 8 | none | none | nop_fill
0x4d2331 | c3 | 8b ff 4a 1c 4d 00 c4 19 | 0 | 0 | 0 | none | none | no_fill
0x4d2495 | c3 | 90 90 90 90 90 90 90 90 | 8 | 0 | 8 | none | none | nop_fill
0x4d2508 | c2 0c 00 | 90 90 90 90 90 83 ec 14 | 5 | 0 | 5 | 0x4d2510 | sub_esp_imm8 | nop_fill
0x4d2780 | c2 08 00 | 90 90 90 90 90 90 90 90 | 8 | 0 | 8 | none | none | nop_fill
0x4d27a5 | c3 | 33 c0 c3 90 90 90 90 90 | 0 | 0 | 0 | none | none | no_fill
0x4d27a8 | c3 | 90 90 90 90 90 90 90 b8 | 7 | 0 | 7 | 0x4d27b0 | mov_reg_imm32 | nop_fill
0x4d27b5 | c3 | 90 90 90 90 90 90 90 90 | 8 | 0 | 8 | none | none | nop_fill
0x4d27c5 | c3 | 90 90 90 90 90 90 90 90 | 8 | 0 | 8 | none | none | nop_fill
0x4d27dd | c2 08 00 | 8b 0d 90 99 7e 00 89 08 | 0 | 0 | 0 | none | none | no_fill
0x4d2805 | c2 08 00 | 90 90 90 90 90 90 90 90 | 8 | 0 | 8 | 0x4d2810 | push_esi | nop_fill
0x4d28ba | c2 04 00 | 90 90 90 8b 41 6c 85 c0 | 3 | 0 | 3 | none | none | nop_fill
0x4d28cc | c3 | 33 c0 c3 51 8b 41 34 99 | 0 | 0 | 0 | none | none | no_fill
0x4d28cf | c3 | 51 8b 41 34 99 81 e2 ff | 0 | 0 | 0 | none | none | no_fill
0x4d2904 | c2 04 00 | 90 90 90 90 90 90 90 90 | 8 | 0 | 8 | none | none | nop_fill
0x4d292b | c2 04 00 | 90 90 53 56 8b f1 33 db | 2 | 0 | 2 | 0x4d2930 | push_ebx | nop_fill
0x4d2959 | c3 | 90 90 90 90 90 90 8a 41 | 6 | 0 | 6 | none | none | nop_fill
0x4d2969 | c2 04 00 | 8b 44 24 04 8b 51 04 2b | 0 | 0 | 0 | 0x4d296c | mov_reg_stack_arg | no_fill
0x4d2978 | c2 04 00 | 90 90 90 90 90 8b 54 24 | 5 | 0 | 5 | 0x4d2980 | mov_reg_stack_arg | nop_fill
0x4d29a6 | c2 08 00 | 90 90 90 90 90 90 90 8b | 7 | 0 | 7 | 0x4d29b0 | mov_reg_stack_arg | nop_fill
0x4d29f6 | c2 04 00 | 5f 5e 5d 32 c0 5b c2 | 0 | 0 | 0 | none | none | no_fill

## E8 rel32 inbound calls

Method: full .text, 64 KiB chunk with 15-byte overlap, disasm_lite, direct call rel32 only. distinct decoded addresses=1394329, direct call instructions=68247, E8 opcode check ok=8296 bad=0, raw E8 byte count=81715.

start | site | inbound_count | caller addresses
--- | --- | ---: | ---
0x4d0860 | 0x4d088d | 0 | none
0x4d08b0 | 0x4d0909 | 1 | 0x6c5fcc
0x4d097f | 0x4d0a06 | 0 | none
0x4d0c90 | 0x4d0cb2 | 0 | none
0x4d0eef | 0x4d0fa5 | 0 | none
0x4d1310 | 0x4d140e | 0 | none
0x4d164f | 0x4d1663 | 0 | none
0x4d2520 | 0x4d255c | 0 | none

selected starts with nonzero E8 inbound: 1/8.

R491 candidate entries shared by more than one site: 0x4d0730, 0x4d0860, 0x4d08b0.

candidate | sites | shared | inbound_count | caller addresses
--- | --- | --- | ---: | ---
0x4d0730 | 0x4d088d,0x4d0909 | True | 0 | none
0x4d0950 | 0x4d0a06 | False | 0 | none
0x4d0c3f | 0x4d0cb2 | False | 0 | none
0x4d0df0 | 0x4d0fa5 | False | 0 | none
0x4d1240 | 0x4d140e | False | 0 | none
0x4d1280 | 0x4d140e | False | 0 | none
0x4d236f | 0x4d255c | False | 0 | none
0x4d24a0 | 0x4d255c | False | 0 | none
0x4d250f | 0x4d255c | False | 0 | none

E8 positive controls, using call targets already observed in R491:

target | inbound_count | sample callers
--- | ---: | ---
0x410170 | 48 | 0x410809,0x41d303,0x41d384,0x420965,0x420af4,0x4385d4,0x438ec3,0x43a353,0x43a842,0x4717d3,0x471893,0x47bbf6,0x4a7a33,0x4c52b3,0x4c5373,0x4c98b7,0x4d08b3,0x4d0989,0x4d0c49,0x4d0ef9
0x4d2db0 | 5 | 0x4d09e7,0x4d0c92,0x4d0f81,0x4d13f1,0x4d2547
0x565730 | 435 | 0x414768,0x414919,0x415d78,0x415e30,0x416b4f,0x41721a,0x417236,0x4184b6,0x418714,0x418864,0x418973,0x418a82,0x418b7e,0x41a557,0x41a666,0x4229a1,0x423172,0x423414,0x4239e5,0x423b45
0x4101c0 | 44 | 0x410968,0x41d498,0x41d712,0x420c58,0x420e02,0x4386f8,0x438b62,0x43a55f,0x471958,0x47274b,0x47b368,0x483a19,0x4a7ad8,0x4a7bb2,0x4c53b8,0x4c5a4f,0x4ca299,0x4d0868,0x4d253b,0x4f519c
0x410320 | 54 | 0x41d78f,0x41e5cf,0x420e4f,0x4253fa,0x4369cf,0x438bdf,0x43a5bf,0x46afbf,0x46d05f,0x4728f3,0x483c22,0x4a7c1f,0x4c5a8f,0x4ca3d2,0x4d24b3,0x504093,0x512491,0x5439ff,0x55511f,0x5f995f
0x410380 | 42 | 0x41d6fc,0x41e54b,0x420dec,0x438b4c,0x43a54b,0x46d00b,0x472731,0x4839ff,0x4a7b9c,0x4c5a3b,0x4ca27f,0x4d2521,0x5031c9,0x5122d0,0x5550cb,0x5f5e8b,0x5f9847,0x6295bc,0x65b3dc,0x69163b
0x4d2e40 | 2 | 0x4d0bf0,0x4d109b
0x7c8b3d | 4497 | 0x401532,0x40153b,0x4015aa,0x4015b3,0x401966,0x4019cd,0x401ad9,0x401b9f,0x402156,0x40217d,0x4025a6,0x402a65,0x402ac9,0x402b3a,0x402b98,0x402be5,0x402f50,0x4032d6,0x4033b3,0x403453
0x7c978a | 336 | 0x40ad6f,0x40afaf,0x40b5ab,0x40bd90,0x40be06,0x40c1e6,0x40c7d6,0x40cbb6,0x40d19f,0x40d20f,0x40d31f,0x40d376,0x40d3f6,0x40d476,0x40d4f6,0x40e03b,0x40e0eb,0x40e19b,0x40e24b,0x40e2fb
0x7c8e17 | 2832 | 0x4011d5,0x4012c5,0x401341,0x4017e4,0x4019ed,0x402050,0x402af7,0x402cf3,0x4063fa,0x406c93,0x406cb7,0x4074e0,0x4078a1,0x407bb3,0x407bf5,0x408467,0x408495,0x4087f7,0x408b7b,0x408b9c

positive-control targets with nonzero inbound: 10/10.

## Site boundaries, base provenance and local dataflow

site | selected entry | entry bytes16 | ret before | ret after | nearest prior candidate | next entry after ret-before | crosses ret from selected | base reg | base last write | confidence | mov reg,ecx
--- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | ---
0x4d088d | 0x4d0860 | 8b 44 24 04 56 8b f1 50 e8 53 f9 f3 ff 33 c0 c6 | 0x4d085f | 0x4d08ab | 0x4d0860 | 0x4d0860 | False | esi | 0x4d0865 mov esi, ecx src=function_argument_ecx | high | 0x4d0865:mov esi, ecx [8b f1]
0x4d0909 | 0x4d08b0 | 56 8b f1 e8 b8 f8 f3 ff 83 c9 ff 33 c0 89 4e 24 | 0x4d08ab | 0x4d0978 | 0x4d08b0 | 0x4d08b0 | False | esi | 0x4d08b1 mov esi, ecx src=function_argument_ecx | high | 0x4d08b1:mov esi, ecx [8b f1]
0x4d0a06 | 0x4d097f | 90 83 ec 30 53 55 56 57 8b f1 e8 e2 f7 f3 ff 8b | 0x4d0978 | 0x4d0c31 | 0x4d097f | 0x4d0980 | False | esi | 0x4d0987 mov esi, ecx src=function_argument_ecx | high | 0x4d0987:mov esi, ecx [8b f1]
0x4d0cb2 | 0x4d0c90 | 56 58 e8 19 21 00 00 c7 45 00 a0 8b 7e 00 c7 45 | 0x4d0c31 | 0x4d0eea | 0x4d0c90 | none | False | esi | none | none | none
0x4d0fa5 | 0x4d0eef | 90 83 ec 40 53 55 56 57 8b f9 e8 72 f2 f3 ff 8b | 0x4d0eea | 0x4d136b | 0x4d0eef | 0x4d0ef0 | False | edi | 0x4d0ef7 mov edi, ecx src=function_argument_ecx | high | 0x4d0ef7:mov edi, ecx [8b f9]
0x4d140e | 0x4d1310 | 6a 00 8d 77 40 83 ec 10 8b c6 8b cc 8b 10 89 11 | 0x4d136b | 0x4d1648 | 0x4d1310 | 0x4d1370 | True | esi | 0x4d1377 mov esi, ecx src=function_argument_ecx | high | 0x4d1377:mov esi, ecx [8b f1]
0x4d1663 | 0x4d164f | 90 83 ec 0c 53 55 56 57 8b f9 8d 44 24 10 50 b9 | 0x4d1648 | 0x4d1885 | 0x4d164f | 0x4d1650 | False | edi | 0x4d1657 mov edi, ecx src=function_argument_ecx | high | 0x4d1657:mov edi, ecx [8b f9]
0x4d255c | 0x4d2520 | 57 e8 5a de f3 ff 33 ed 3b c5 0f 8c 49 02 00 00 | 0x4d2508 | 0x4d2780 | 0x4d2520 | 0x4d2510 | False | edi | none | none | none

Relevant detail-window instructions (calls, writes to ecx/esi/edi, and the disp0 installer write):

site 0x4d088d from entry 0x4d0860:
- 0x4d0868 e8 53 f9 f3 ff | call 0x4101c0

site 0x4d0909 from entry 0x4d08b0:
- 0x4d08b3 e8 b8 f8 f3 ff | call 0x410170

site 0x4d0a06 from entry 0x4d097f:
- 0x4d0989 e8 e2 f7 f3 ff | call 0x410170
- 0x4d09c7 e8 64 4d 09 00 | call 0x565730
- 0x4d09e7 e8 c4 23 00 00 | call 0x4d2db0

site 0x4d0cb2 from entry 0x4d0c90:
- 0x4d0c92 e8 19 21 00 00 | call 0x4d2db0

site 0x4d0fa5 from entry 0x4d0eef:
- 0x4d0ef9 e8 72 f2 f3 ff | call 0x410170
- 0x4d0f5b e8 d0 47 09 00 | call 0x565730
- 0x4d0f81 e8 2a 1e 00 00 | call 0x4d2db0

site 0x4d140e from entry 0x4d1310:
- 0x4d1338 e8 53 14 20 00 | call 0x6d2790
- 0x4d1379 e8 f2 ed f3 ff | call 0x410170
- 0x4d13d1 e8 5a 43 09 00 | call 0x565730
- 0x4d13f1 e8 ba 19 00 00 | call 0x4d2db0

site 0x4d1663 from entry 0x4d164f:

site 0x4d255c from entry 0x4d2520:
- 0x4d2521 e8 5a de f3 ff | call 0x410380
- 0x4d253b e8 80 dc f3 ff | call 0x4101c0
- 0x4d2547 e8 64 08 00 00 | call 0x4d2db0

## 0x4d255c edi trace, first 128 bytes from 0x4d2520

entry bytes16=57 e8 5a de f3 ff 33 ed 3b c5 0f 8c 49 02 00 00; first instruction=push edi [57]; insns=37; origin=incoming_callee_saved_edi_saved_at_entry; callee-saved pattern=True; call-return pattern=False.

addr | bytes | instruction | source | confidence
--- | --- | --- | --- | ---
0x4d2520 | 57 | push edi | incoming_callee_saved_edi | high

## Consolidation, controls and self-tests

- distinct selected entries: 8
- sites whose selected entry crosses a ret before the installer: 1
- base registers traced to ecx/this: 6/8
- selected entries with nonzero E8 inbound: 1/8
- self-tests passed: 18/18
- sha256_matches_R491: PASS (0x73201cc021497c95 actual=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476)
- size_matches_R491: PASS (4825360)
- imagebase_is_0x400000: PASS (0x400000)
- text_section_present: PASS (.text)
- text_raw_file_bounds: PASS (0x1000+0x3e0000)
- range_inside_text: PASS (0x4d0730..0x4d2a00)
- eight_baseline_sites_verified: PASS (8/8)
- positive_control_eight_writes: PASS (8/8)
- negative_shift_plus1_zero: PASS (0)
- negative_shift_plus2_zero: PASS (0)
- negative_last_byte_01_zero: PASS (0)
- negative_deadbeef_zero: PASS (0)
- lite_range_decoded: PASS (insns=2842 covered=8912)
- ret_rows_nonempty: PASS (ret_count=32)
- all_sites_have_ret_before_and_after: PASS (8/8)
- full_call_scan_e8_opcode_ok: PASS (ok=8296 bad=0)
- positive_control_known_e8_target_nonzero: PASS (nonzero_targets=10)
- all_sites_have_base_reg: PASS (8/8)

## Verdict

code: H1_STRUCTURAL_PARTIAL_H3_CALLGRAPH_RESIDUAL

H1 structural part supported: eight distinct selected prologue windows, 1/8 ret crossings from selected entry to installer site, and 6/8 base registers trace back to ecx/this. H1 call-graph part not supported: only 1/8 selected entries have nonzero E8 rel32 inbound calls; the other 7 have zero direct E8 callers in the linear .text decode. H2 fewer-functions evidence: 1/8 selected entries cross a ret before their site; 8 distinct selected entries. H3 residual applies to the call graph: indirect calls, jump tables, imported thunks or exception tables can explain zero direct inbound counts, so eight independent runtime constructors are not proved. Specifically, 0x4d140e: R491 entry 0x4d1310 crosses ret 0x4d136b (c2 08 00); the ret-following prologue candidate is 0x4d1370, with mov esi,ecx at 0x4d1377 supplying the base, and its direct E8 inbound count is 0. No runtime object identity claim is made.
