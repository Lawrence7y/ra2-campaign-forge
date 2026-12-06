# S382 R382 Card A Summary

- Role: executor; family: hy4; provider: magpie-anthropic; model: work/cn:hy4flash-free
- Turn count requested: 80
- Actual harness turn count: 15
- Scope: static raw-file analysis only; gamemd.exe was not launched; no runtime ordering or values asserted.
- Result: `_r382/cardA/result.json`
- Evidence: `_r382/cardA/evidence.txt`

## Verdict: H1

The raw file itself contains a static .data dword table whose first entries are exact .text addresses, and 0x7cbdaf detail-decodes as mov eax,[0x87beb8] / test eax,eax / call eax with those addresses decoding as code, so it is a static callback table rather than data-only or undecidable bytes.

## Key raw observations

- SHA256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (PASS)
- `0x87beb8` is raw-mapped `.data`; eight dwords: 0x7c8f46, 0x7c8f5d, 0x7c8f5d, 0x0, 0x0, 0x0, 0x0, 0x3fe00000
- 0x7cbdaf detail chain: mov eax, dword ptr [0x87beb8] -> test eax, eax -> je 0x7cbdba -> call eax -> push 0x815dbc
- First walker call: 0x7cbdc9; reached=True
- Direct E8/E9 counted hits: 0; raw dword counted hits: 3
- 0x812000 comparison: 0x812000
- Symbols exact-address hits: 0; fabricated hits: 0

## Invariants

All invariants PASS: PASS

- `sha256_matches_expected`: PASS
- `image_base_0x400000`: PASS
- `text_section_target`: PASS
- `data_section_target`: PASS
- `positive_control_0x7cbdaf`: PASS
- `positive_control_0x7cbed3`: PASS
- `positive_control_0x87beb8`: PASS
- `bytes16_0x7c8f46_present`: PASS
- `bytes16_0x7c8f5d_present`: PASS
- `detail_decode_mov_test_call_eax`: PASS
- `first_walker_call_reached_0x7cbed3`: PASS
- `eight_dwords_dumped`: PASS
- `first_two_dwords_are_text_code`: PASS
- `code_decode_0x7c8f46`: PASS
- `code_decode_0x7c8f5d`: PASS
- `e8e9_hits_detail_verified`: PASS
- `raw_dword_hits_exact_verified`: PASS
- `cmp_0x812000_detail_verified`: PASS
- `plus_0x10000_rejected`: PASS
- `0xdeadbeef_unmapped`: PASS
- `fabricated_symbol_zero_hits`: PASS
- `bss_no_raw_bytes`: PASS
- `no_runtime_claims`: PASS
- `all_invariants_pass`: PASS
