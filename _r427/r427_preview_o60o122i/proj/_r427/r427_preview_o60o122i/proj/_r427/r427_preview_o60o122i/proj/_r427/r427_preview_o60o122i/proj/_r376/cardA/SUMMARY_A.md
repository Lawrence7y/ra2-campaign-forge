# SUMMARY_A

**Verdict: H2 (callback-chain termination / state cleanup).** Both landing arms push mapped .data range bounds and call the same helper 0x7cbed3, which walks the bracketed dword table with mov eax,[esi] / test eax,eax / call eax; this is callback-chain termination/state cleanup, not plain string logging.

- file sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- boundary sweep: 90 instructions, all_valid=True, covers_0x7cbed0=True, landings_exact=True
- arms: 0x7cbe81 pushes 0x815dd0/0x815dc0 -> 0x7cbed3; 0x7cbe92 pushes 0x815ddc/0x815dd4 -> 0x7cbed3; no arm-local deref/indirect call
- byte-verified e8 sites 0x7cbe8b/0x7cbe9c both target shared helper 0x7cbed3 (card-cited 0x7cbe89/0x7cbe9a are +2 earlier)
- helper 0x7cbed3: cmp/jae loop, mov eax,[esi], test eax,eax, call eax, add esi,4 -> callback-chain walker
- .data tables: 0x7cbe81 [0x815dc0,0x815dd0) dwords=['0x0', '0x7cb3e5', '0x7d5791', '0x7de12f'] sections=[None, '.text', '.text', '.text'], 0x7cbe92 [0x815dd4,0x815ddc) dwords=['0x0', '0x7d9fbd'] sections=[None, '.text']
- positive controls: bytes16_0x7cbe81=PASS, bytes16_0x7cbe92=PASS, bytes16_0x7cbe3e=PASS, bytes16_0x7cbe54=PASS, file_sha256=PASS, va_minus_base_formula=PASS, text_section_layout=PASS, e8_call_bytes_at_byte_verified_sites=PASS
- negative controls: mid_instruction_0x7cbe82=PASS, unmapped_0xdeadbeef=PASS, fabricated_symbol_zero_hits=PASS
- invariants: 18/18 PASS; all_invariants_pass=True
- actual harness turn count: 11
- artifacts: `_r376/cardA/result.json`, `_r376/cardA/evidence.txt`
