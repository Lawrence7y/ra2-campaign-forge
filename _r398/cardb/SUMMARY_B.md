# S398 R398 Card B Summary

- Turn count: 6
- SHA256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (PASS)
- ImageBase: 0x400000; .text={'name': '.text', 'virtual_address': '0x1000', 'va_start': '0x401000', 'raw_offset': '0x1000', 'raw_size': '0x3e0000', 'virtual_size': '0x3df38d'}; .data={'name': '.data', 'virtual_address': '0x412000', 'va_start': '0x812000', 'raw_offset': '0x412000', 'raw_size': '0x6c000', 'virtual_size': '0x367be4'}
- Byte checks: 6/6 PASS
- E8 call targets: {"0x7d1063": "0x7d06e8", "0x7d33df": "0x7d06e8"}; PASS=True

## ESI producer windows
### site_0x7d1040
- AND VA: 0x7d1040, window 0x7d0f40..0x7d1040, decoded=107
- Last 12 before AND:
  - `0x7d1024` `6a09` `push 9`
  - `0x7d1026` `e82bcaffff` `call 0x7cda56`
  - `0x7d102b` `59` `pop ecx`
  - `0x7d102c` `eb27` `jmp 0x7d1055`
  - `0x7d102e` `6a09` `push 9`
  - `0x7d1030` `e821caffff` `call 0x7cda56`
  - `0x7d1035` `85f6` `test esi, esi`
  - `0x7d1037` `59` `pop ecx`
  - `0x7d1038` `7503` `jne 0x7d103d`
  - `0x7d103a` `6a01` `push 1`
  - `0x7d103c` `5e` `pop esi`
  - `0x7d103d` `83c60f` `add esi, 0xf`
- Last write to esi before AND: `0x7d103d 83c60f add esi, 0xf`; kind=add; globals=[]
- First esi load in window: `0x7d0f41 5e pop esi`; globals=[]
### site_0x7d3391
- AND VA: 0x7d3391, window 0x7d3291..0x7d3391, decoded=102
- Last 12 before AND:
  - `0x7d3375` `56` `push esi`
  - `0x7d3376` `8b74240c` `mov esi, dword ptr [esp + 0xc]`
  - `0x7d337a` `57` `push edi`
  - `0x7d337b` `0faf742414` `imul esi, dword ptr [esp + 0x14]`
  - `0x7d3380` `83fee0` `cmp esi, -0x20`
  - `0x7d3383` `8bde` `mov ebx, esi`
  - `0x7d3385` `770d` `ja 0x7d3394`
  - `0x7d3387` `85f6` `test esi, esi`
  - `0x7d3389` `7503` `jne 0x7d338e`
  - `0x7d338b` `6a01` `push 1`
  - `0x7d338d` `5e` `pop esi`
  - `0x7d338e` `83c60f` `add esi, 0xf`
- Last write to esi before AND: `0x7d338e 83c60f add esi, 0xf`; kind=add; globals=[]
- First esi load in window: `0x7d329e 46 inc esi`; globals=[]

## AND pattern consistency
- `83e6f0` occurrences in .text: 5; first10=['0x7c94a7', '0x7cffe5', '0x7d0fee', '0x7d1040', '0x7d3391']; 0x7d1040=True; 0x7d3391=True

## Symbols
- `7d1040`: count=0, first5=[]
- `7d3391`: count=0, first5=[]
- `7d06e8`: count=0, first5=[]
- `b782c4`: count=0, first5=[]
- `ZZZ_NO_SUCH_398_B`: count=0, first5=[]

## Verdict
- **H1**: Both windows show the identical immediately preceding esi producer `add esi,0xf` at 0x7d103d/0x7d338e with no global VA referenced, so the two AND sites converge on the same local pattern before masking.

## Controls
- positive=PASS, negative=PASS
  - positive.sha256_matches_precheck=True
  - positive.byte_strings_all_match=True
  - positive.both_e8_targets_resolve_to_0x7d06e8=True
  - positive.image_base_matches=True
  - positive.sections_match_precheck=True
  - negative.fabricated_token_zero_hits=True
  - negative.and_sites_distinct=True
  - negative.all_reported_vas_roundtrip=True
  - negative.no_runtime_values_inferred=True

## Invariants
- file_hash_verified: PASS
- pe_sections_mapped: PASS
- byte_strings_verified: PASS
- detail_redecode_bounded_le_24: PASS
- detail_never_on_whole_window: PASS
- and_pattern_count_reported: PASS
- symbol_tokens_reported: PASS
- negative_controls_pass: PASS
- verdict_is_h1_h2_or_h3: PASS
- only_writes_under_cardb: PASS
