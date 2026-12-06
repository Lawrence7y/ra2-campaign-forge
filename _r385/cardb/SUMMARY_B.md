# S385 R385 Card B SUMMARY

- Verdict: **H2**
- Distinguishing sentence: At least one residual function window has byte-verified distinct absolute index base (0xb78a80; evidence=0x7d94b5: 8d0c9d808ab700 at 0xb78a80) or initializer-like direct call target (none).
- Actual harness turn count: **21 assistant turns including this final report** (18 tool rounds at write time).
- File sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (expected `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`).
- Raw E8 census: 0x7cda56=71, 0x7cd9f5=55; residual=19; boundaries found=19/19.
- Positive controls: bytes16_0x7cda56=PASS, bytes16_0x7cd9f5=PASS, raw_e8_count_0x7cda56=PASS, raw_e8_count_0x7cd9f5=PASS, residual_count=PASS, bytes5_call_0x7cb2ed=PASS, bytes16_0x87c2a8=PASS.
- Negative controls: shift_text_va_plus_0x10000_rejected=PASS, 0xdeadbeef_unmapped=PASS, fabricated_symbol_zero_hits=PASS, raw_scan_hits_detail_verified=PASS, bss_only_0xb781a0_rejected=PASS, no_raw_derived_runtime_claim=PASS.
- Invariants: file_sha256=PASS, image_base=PASS, pefile_section_mapping=PASS, data_bss_tail_no_raw=PASS, raw_e8_census_counts=PASS, residual_count=PASS, positive_controls=PASS, negative_controls=PASS, detail_before_counting=PASS, no_whole_text_detail_disasm=PASS, write_scope=PASS, no_runtime_claims=PASS.
- Initializer 48-slot array span=192 bytes (48*4); per-index guarded path=True; all-48-iteration NOT established; bound constants=[0].
- Alternate index bases with byte evidence: ['0xb78a80']; alternate initializer candidates: [].
  - H2 evidence at 0x7d94b5: 8d0c9d808ab700 base=0xb78a80, whole-file raw dwords=38, detail-verified .text consumers=38.
- Artifacts: `result.json`, `evidence.txt`, `SUMMARY_B.md` under `_r385/cardb/`.
- Method: static raw-file analysis only; no gamemd.exe launch, no whole-text detail=True disassembly, no runtime claims.
