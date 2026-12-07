# S493 Card A - 0x4d2db0 shared-call-edge forensics (80 rounds)

Static-only t628 run. gamemd.exe was never started and no dynamic injection was used. One consolidated Python run emitted every number below, evidence.json and this summary. Full .text decoding used disasm_lite in 64 KiB chunks with 15-byte overlap; detail=True was used only on the single 0x4d2db0 function window.

## Work item 1 - identity and installer byte anchors

- sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- size: 4825360 bytes
- imagebase: 0x400000
- entry_rva: 0x3cd80f
- section .text va=0x401000 rva=0x1000 virtual_size=0x3df38d raw_ptr=0x1000 raw_size=0x3e0000
- section .rdata va=0x7e1000 rva=0x3e1000 virtual_size=0x30074 raw_ptr=0x3e1000 raw_size=0x31000
- section .data va=0x812000 rva=0x412000 virtual_size=0x367be4 raw_ptr=0x412000 raw_size=0x6c000
- section .rsrc va=0xb7a000 rva=0x77a000 virtual_size=0x18128 raw_ptr=0x47e000 raw_size=0x19000
- section .detour va=0xb93000 rva=0x793000 virtual_size=0x2718 raw_ptr=0x497000 raw_size=0x3000

site | bytes16 | disp0 | disp4 | opcode38 | opcode1c | verified
--- | --- | --- | --- | --- | --- | ---
0x4d088d | c7 06 38 8b 7e 00 c7 46 04 1c 8b 7e 00 c7 46 08 | 0x7e8b38 @ 0x4d088f | 0x7e8b1c @ 0x4d0896 | True | True | True
0x4d0909 | c7 06 38 8b 7e 00 c7 46 04 1c 8b 7e 00 c7 46 08 | 0x7e8b38 @ 0x4d090b | 0x7e8b1c @ 0x4d0912 | True | True | True
0x4d0a06 | c7 06 38 8b 7e 00 c7 46 04 1c 8b 7e 00 c7 46 08 | 0x7e8b38 @ 0x4d0a08 | 0x7e8b1c @ 0x4d0a0f | True | True | True
0x4d0cb2 | c7 06 38 8b 7e 00 c7 46 04 1c 8b 7e 00 c7 46 08 | 0x7e8b38 @ 0x4d0cb4 | 0x7e8b1c @ 0x4d0cbb | True | True | True
0x4d0fa5 | c7 07 38 8b 7e 00 c7 47 04 1c 8b 7e 00 c7 47 08 | 0x7e8b38 @ 0x4d0fa7 | 0x7e8b1c @ 0x4d0fae | True | True | True
0x4d140e | c7 06 38 8b 7e 00 c7 46 04 1c 8b 7e 00 c7 46 08 | 0x7e8b38 @ 0x4d1410 | 0x7e8b1c @ 0x4d1417 | True | True | True
0x4d1663 | c7 07 38 8b 7e 00 c7 47 04 1c 8b 7e 00 c7 47 08 | 0x7e8b38 @ 0x4d1665 | 0x7e8b1c @ 0x4d166c | True | True | True
0x4d255c | c7 07 38 8b 7e 00 c7 47 04 1c 8b 7e 00 c7 47 08 | 0x7e8b38 @ 0x4d255e | 0x7e8b1c @ 0x4d2565 | True | True | True

Positive disp0/disp4 pairs verified: 8/8. Negative controls: shift+1=0, shift+2=0, last-byte-01=0, deadbeef=0.

## Work item 2 - full .text E8 rel32 callers of 0x4d2db0

Method: full .text, 64 KiB chunks with 15-byte overlap, disasm_lite, direct call rel32 only. distinct decoded addresses=1394329, direct call instructions=68247, E8 opcode check ok=5 bad=0.

Target 0x4d2db0 has 5 direct E8 callers: 0x4d09e7, 0x4d0c92, 0x4d0f81, 0x4d13f1, 0x4d2547.

Wrong-anchor inbound controls (must all be 0): 0x4d2db1=0, 0x4d2db2=0, 0xdeadbeef=0.

## Work item 3 - caller segment attribution

Candidate entries: 0x4d0860, 0x4d08b0, 0x4d097f, 0x4d0c90, 0x4d0eef, 0x4d1310, 0x4d164f, 0x4d2520. Intervals: [0x4d0860..0x4d08b0), [0x4d08b0..0x4d097f), [0x4d097f..0x4d0c90), [0x4d0c90..0x4d0eef), [0x4d0eef..0x4d1310), [0x4d1310..0x4d164f), [0x4d164f..0x4d2520), [0x4d2520..0x4d2a00) up to 0x4d2a00.

caller | segment | segment site | nearest site | distance | is install site | pre32(d0,d4) | post32(d0,d4)
--- | --- | --- | --- | ---: | --- | --- | ---
0x4d09e7 | 0x4d097f..0x4d0c90 | 0x4d0a06 | 0x4d0a06 | 31 | False | (0,0) | (1,0)
0x4d0c92 | 0x4d0c90..0x4d0eef | 0x4d0cb2 | 0x4d0cb2 | 32 | False | (0,0) | (0,0)
0x4d0f81 | 0x4d0eef..0x4d1310 | 0x4d0fa5 | 0x4d0fa5 | 36 | False | (0,0) | (0,0)
0x4d13f1 | 0x4d1310..0x4d164f | 0x4d140e | 0x4d140e | 29 | False | (0,0) | (1,0)
0x4d2547 | 0x4d2520..0x4d2a00 | 0x4d255c | 0x4d255c | 21 | False | (0,0) | (1,1)

Distinct installer segments containing a caller: [2, 3, 4, 5, 7]. Non-install-site callers: 5, in segments [2, 3, 4, 5, 7].

## Work item 4 - 0x4d2db0 function detail decode

Detail-decoded 53 instructions over 127 bytes from 0x4d2db0 (>=96 required); first ret at 0x4d2dfe marks the function body end at 79 bytes. Instructions past the ret are listed for transparency; statistics below are body-only.

addr | bytes | instruction | regs_read | regs_write
--- | --- | --- | --- | ---
0x4d2db0 | 53 | push ebx | esp | esp
0x4d2db1 | 56 | push esi | esp | esp
0x4d2db2 | 57 | push edi | esp | esp
0x4d2db3 | 8b 7c 24 10 | mov edi, dword ptr [esp + 0x10] |  | 
0x4d2db7 | 8b f1 | mov esi, ecx |  | 
0x4d2db9 | 33 db | xor ebx, ebx |  | eflags
0x4d2dbb | 3b fb | cmp edi, ebx |  | eflags
0x4d2dbd | 89 5e 04 | mov dword ptr [esi + 4], ebx |  | 
0x4d2dc0 | 89 7e 08 | mov dword ptr [esi + 8], edi |  | 
0x4d2dc3 | c6 46 0c 01 | mov byte ptr [esi + 0xc], 1 |  | 
0x4d2dc7 | 88 5e 0d | mov byte ptr [esi + 0xd], bl |  | 
0x4d2dca | c7 06 c0 8b 7e 00 | mov dword ptr [esi], 0x7e8bc0 |  | 
0x4d2dd0 | 74 66 | je 0x4d2e38 | eflags | 
0x4d2dd2 | 8b 54 24 14 | mov edx, dword ptr [esp + 0x14] |  | 
0x4d2dd6 | 3b d3 | cmp edx, ebx |  | eflags
0x4d2dd8 | 74 27 | je 0x4d2e01 | eflags | 
0x4d2dda | 8d 4f ff | lea ecx, [edi - 1] |  | 
0x4d2ddd | 3b cb | cmp ecx, ebx |  | eflags
0x4d2ddf | 7c 15 | jl 0x4d2df6 | eflags | 
0x4d2de1 | 8d 42 08 | lea eax, [edx + 8] |  | 
0x4d2de4 | 41 | inc ecx |  | eflags
0x4d2de5 | 89 58 f8 | mov dword ptr [eax - 8], ebx |  | 
0x4d2de8 | 89 58 fc | mov dword ptr [eax - 4], ebx |  | 
0x4d2deb | 88 18 | mov byte ptr [eax], bl |  | 
0x4d2ded | 89 58 04 | mov dword ptr [eax + 4], ebx |  | 
0x4d2df0 | 83 c0 10 | add eax, 0x10 |  | eflags
0x4d2df3 | 49 | dec ecx |  | eflags
0x4d2df4 | 75 ef | jne 0x4d2de5 | eflags | 
0x4d2df6 | 89 56 04 | mov dword ptr [esi + 4], edx |  | 
0x4d2df9 | 8b c6 | mov eax, esi |  | 
0x4d2dfb | 5f | pop edi | esp | esp
0x4d2dfc | 5e | pop esi | esp | esp
0x4d2dfd | 5b | pop ebx | esp | esp
0x4d2dfe | c2 08 00 | ret 8 | esp | esp
0x4d2e01 | 8b c7 | mov eax, edi |  | 
0x4d2e03 | c1 e0 04 | shl eax, 4 |  | eflags
0x4d2e06 | 50 | push eax | esp | esp
0x4d2e07 | e8 0b 60 2f 00 | call 0x7c8e17 | eip,esp | esp
0x4d2e0c | 83 c4 04 | add esp, 4 |  | eflags
0x4d2e0f | 3b c3 | cmp eax, ebx |  | eflags
0x4d2e11 | 74 1e | je 0x4d2e31 | eflags | 
0x4d2e13 | 8d 57 ff | lea edx, [edi - 1] |  | 
0x4d2e16 | 3b d3 | cmp edx, ebx |  | eflags
0x4d2e18 | 7c 15 | jl 0x4d2e2f | eflags | 
0x4d2e1a | 8d 48 08 | lea ecx, [eax + 8] |  | 
0x4d2e1d | 42 | inc edx |  | eflags
0x4d2e1e | 89 59 f8 | mov dword ptr [ecx - 8], ebx |  | 
0x4d2e21 | 89 59 fc | mov dword ptr [ecx - 4], ebx |  | 
0x4d2e24 | 88 19 | mov byte ptr [ecx], bl |  | 
0x4d2e26 | 89 59 04 | mov dword ptr [ecx + 4], ebx |  | 
0x4d2e29 | 83 c1 10 | add ecx, 0x10 |  | eflags
0x4d2e2c | 4a | dec edx |  | eflags
0x4d2e2d | 75 ef | jne 0x4d2e1e | eflags | 

Register write counts: {'ecx': 4, 'esi': 3, 'edi': 4}; register read counts: {'ecx': 5, 'esi': 10, 'edi': 6}.
Stack-arg [esp+4/8] events: 0; object disp0/disp4 events: 5; const0 text events: 0; const4 text events: 0; calls in body: 0; loads from a pointer before first call: 11.
Raw function body contains disp0 constant 0x7e8b38: False; disp4 constant 0x7e8b1c: False.

Object-pointer loads before the first call: 0x4d2db3 mov edi, dword ptr [esp + 0x10]; 0x4d2dbd mov dword ptr [esi + 4], ebx; 0x4d2dc0 mov dword ptr [esi + 8], edi; 0x4d2dc3 mov byte ptr [esi + 0xc], 1; 0x4d2dc7 mov byte ptr [esi + 0xd], bl; 0x4d2dca mov dword ptr [esi], 0x7e8bc0; 0x4d2dd2 mov edx, dword ptr [esp + 0x14]; 0x4d2de1 lea eax, [edx + 8]; 0x4d2deb mov byte ptr [eax], bl; 0x4d2ded mov dword ptr [eax + 4], ebx; 0x4d2df6 mov dword ptr [esi + 4], edx.

## Work item 5 - E8 positive and negative controls

target | inbound_count
--- | ---:
0x410170 | 48
0x4101c0 | 44
0x410320 | 54
0x410380 | 42
0x565730 | 435
0x6d2790 | 58
0x4d2db0 | 5

Positive-control targets with nonzero inbound: 7/7 (require >=5).
Negative wrong-anchor (+1, +2, deadbeef) and byte-anchor (shift+1/+2, last-byte-01) controls: all zero = True.

## Work item 6 - consolidation, self-tests, verdict

- self-tests passed: 19/19
- sha256_matches_R492: PASS (73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476)
- size_matches_R492: PASS (4825360)
- imagebase_is_0x400000: PASS (0x400000)
- text_section_present: PASS (.text)
- target_inside_text: PASS (0x4d2db0)
- eight_baseline_sites_verified: PASS (8/8)
- negative_shift_plus1_zero: PASS (0)
- negative_shift_plus2_zero: PASS (0)
- negative_last_byte_01_zero: PASS (0)
- negative_deadbeef_zero: PASS (0)
- wrong_anchor_target_plus1_zero: PASS (0)
- wrong_anchor_target_plus2_zero: PASS (0)
- wrong_anchor_deadbeef_zero: PASS (0)
- full_call_scan_nonempty: PASS (68247)
- e8_opcode_check_ok: PASS (ok=5 bad=0)
- positive_control_5plus_nonzero: PASS (7/7)
- target_detail_reached_ret: PASS (0x4d2dfe)
- detail_decode_span_at_least_96_bytes: PASS (127)
- all_target_callers_attributed: PASS (5)

### Verdict

code: H1_SHARED_INITIALIZATION

0x4d2db0 has 5 direct E8 rel32 callers (all verified E8 opcode, none is an install site itself); they fall in 5 distinct installer segments [2, 3, 4, 5, 7], with 3 of 8 segments having no direct edge (['0x4d0860', '0x4d08b0', '0x4d164f']). H1 supported (shared init across >=3 installer intervals) Function-body detail shows 0x4d2db0 takes this in ecx (mov esi,ecx at 0x4d2db7) plus two stack arguments [esp+0x10]/[esp+0x14], and initializes a helper object at [esi] with vtable 0x7e8bc0 plus disp4/disp8/disp0c/disp0d fields; it does NOT write the installer constants 0x7e8b38/0x7e8b1c (raw body contains neither). The table writes occur in the callers' function bodies (disp0 writes in the +32B window of 3 of 5 callers). So 0x4d2db0 is a shared helper-object constructor used by several installer functions, not the table installer itself, and 'shared across all eight sites' is not established. H3 residual: static E8 edges cannot prove that callers pass the same runtime object, and cannot exclude indirect calls/jump tables feeding the remaining segments.

### Still missing evidence

Static E8 edges cannot prove runtime object identity: whether all callers pass the same object into 0x4d2db0, and whether indirect calls/jump tables route the seven install sites with zero direct E8 entry, require dynamic sampling on win-main (out of scope for this static card).
