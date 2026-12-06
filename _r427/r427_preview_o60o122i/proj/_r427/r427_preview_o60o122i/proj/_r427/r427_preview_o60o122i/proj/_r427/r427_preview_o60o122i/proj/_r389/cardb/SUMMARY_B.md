# S389 R389 Card B summary

- Verdict: **H1**
- Distinguishing observation: All four raw occurrences are displacement operands of decoded instructions accessing the same absolute dword 0x87C2A4, localized to two bounded code families (0x7D5Fxx and 0x7D94Fxx), so the raw evidence supports a single shared global dword flag rather than a table-local status byte.
- EXE SHA256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (PASS)
- Image base: `0x400000`
- Raw dword census: `4` hits at 0x7d5f08, 0x7d5f79, 0x7d94f3, 0x7d9576
- All raw hits detail-verified before counting: `True`
- Positive controls: 0x7d5f08=PASS, 0x7d5f79=PASS, 0x7d94f3=PASS, 0x7d9576=PASS, 0x7d94f1=PASS, 0x7d94c4=PASS, 0x7d9601=PASS
- Shifted VA controls: 0x7d5f08+0x10000=PASS, 0x7d5f79+0x10000=PASS, 0x7d94f3+0x10000=PASS, 0x7d9576+0x10000=PASS
- 0xDEADBEEF unmapped: `PASS`
- Fabricated symbol hits: `0` (PASS)
- BSS value rejection: `PASS`
- Actual harness turn count: **10**

## Invariants
- exe_sha256: PASS
- image_base: PASS
- all_four_occurrences_detail_classified: PASS
- raw_dword_count_exactly_four: PASS
- no_extra_text_raw_hit: PASS
- all_positive_control_bytes_match: PASS
- all_shifted_text_va_controls_rejected: PASS
- deadbeef_unmapped: PASS
- fabricated_symbol_zero_hits: PASS
- bss_value_rejected: PASS
- no_runtime_claim_labeled_as_raw_fact: PASS

## Scope note
- Only raw-file/static decode facts are recorded. No runtime value, lock ownership, or runtime flag state is asserted.
- Detail decoding was limited to four 96-byte windows and containing hit instructions; broad sweeps used lite disassembly only.
