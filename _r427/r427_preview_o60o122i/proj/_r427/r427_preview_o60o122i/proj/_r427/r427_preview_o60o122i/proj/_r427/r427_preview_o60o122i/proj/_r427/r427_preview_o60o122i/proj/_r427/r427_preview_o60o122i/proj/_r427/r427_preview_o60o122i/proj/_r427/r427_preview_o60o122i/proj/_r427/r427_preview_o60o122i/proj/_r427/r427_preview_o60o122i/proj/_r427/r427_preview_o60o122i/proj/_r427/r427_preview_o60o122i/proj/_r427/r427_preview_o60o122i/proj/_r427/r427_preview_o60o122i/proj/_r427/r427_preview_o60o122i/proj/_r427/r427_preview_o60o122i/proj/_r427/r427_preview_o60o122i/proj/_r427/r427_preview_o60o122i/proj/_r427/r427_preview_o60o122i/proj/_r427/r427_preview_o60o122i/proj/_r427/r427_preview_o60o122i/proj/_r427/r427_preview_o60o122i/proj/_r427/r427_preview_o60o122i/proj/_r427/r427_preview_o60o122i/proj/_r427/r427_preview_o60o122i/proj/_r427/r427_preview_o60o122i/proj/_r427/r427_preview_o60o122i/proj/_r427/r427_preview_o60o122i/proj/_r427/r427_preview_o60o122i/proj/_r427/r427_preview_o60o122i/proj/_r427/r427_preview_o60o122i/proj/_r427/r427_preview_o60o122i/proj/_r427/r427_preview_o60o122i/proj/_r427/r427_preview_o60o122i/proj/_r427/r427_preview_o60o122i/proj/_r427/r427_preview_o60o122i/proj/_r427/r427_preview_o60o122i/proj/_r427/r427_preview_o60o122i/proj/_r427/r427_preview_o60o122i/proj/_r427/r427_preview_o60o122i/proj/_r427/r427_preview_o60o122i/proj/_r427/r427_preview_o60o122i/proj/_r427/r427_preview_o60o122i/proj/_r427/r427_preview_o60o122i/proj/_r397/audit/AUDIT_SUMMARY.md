# S397 R397 Audit - Independent Recompute Summary

- auditor: hy4 / work/cn:hy4flash-free (magpie-anthropic)
- harness_turn_count: 6 (requested budget 65)
- exe sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- symbols sha256: `4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688`
- method: streaming sha256; pefile section headers; capstone CS_MODE_32 skipdata on <=512B windows; detail=True only on narrow windows; no whole-.text detail disasm; no gamemd.exe launch

## Per-claim verdicts

| Claim | Status | Key measured value |
|---|---|---|
| A1 | CONFIRMED | sha=73201cc021497c95…; imgbase=0x400000; .text VA/raw/rsize=0x401000/0x1000/0x3e0000; .data=0x812000/0x412000/0x6c000 |
| A2 | CONFIRMED | thunk=a1c882b70085c0740fff742404ffd0; setter=MATCH |
| A3 | CONFIRMED | 0x7c9461->0x7d06e8(True); 0x7d1063->0x7d06e8(True); 0x7d33df->0x7d06e8(True) |
| A4 | CONFIRMED | push 7c945d=ff742404, 7d1062=56, 7d33de=56; esi 7d1040=83e6f0, 7d3391=83e6f0; esp4-writers@7c9461=0raw/0cap |
| A5 | CONFIRMED | cmp@7d1059=833dc482b70000, @7d33d5=833dc482b70000; @7c9461 count=0; c482b700 sites OK=True |
| A6 | CONFIRMED | c482b700=3(exp3), c882b700=4(exp4); c4 writes=0, c8 writes=1 @0x7d06d2 opcode=a3 |
| A7 | CONFIRMED | counts={'7d06e8': 0, '7c9461': 0, '7d1063': 0, '7d33df': 0, 'b782c4': 0, 'b782c8': 0, 'ZZZ_NO_SUCH_397_A': 0, 'ZZZ_NO_SUCH_397_B': 0} |
| A8 | CONFIRMED | cardA detail bytes=228(exp228), cardB detail count=7(exp7); runtime-value claims=0 |

## Positive controls

- PASS: file_hash_matches_expected
- PASS: imagebase_matches
- PASS: section_mapping_matches
- PASS: exact_thunk_bytes_present
- PASS: exact_setter_bytes_present
- PASS: three_e8_resolve
## Negative controls

- PASS: fabricated_token_B_zero_hits 
- PASS: fabricated_token_B_count 0
- PASS: wrong_thunk_address_0x7d06e0_differs 
- PASS: wrong_thunk_bytes 5ec3a1c882b700c3a1c882b70085c0
- PASS: bogus_pattern_deadbeef_zero_hits 
- PASS: bogus_pattern_count 0

## Overall: ALL_CONFIRMED

All values recomputed directly from raw bytes / symbols.json. MISMATCH reported honestly if any supplied claim conflicts with raw bytes.
