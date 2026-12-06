# S388-R388-A SUMMARY (executor, hy4)

- Harness turns used: 5
- File: `ra2bench/gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (match=True)
- ImageBase `0x400000`; sections mapped via pefile; .text VA `0x401000`..`0x7e1000`, .rdata `0x7e1000`..`0x812000` raw, .data `0x812000`..`0x87e000` raw, BSS tail `0x87e000`..`0xb79be4`.
- Positive-control bytes16: 12/12 match.
- Raw dword census: 0xb78a80 38/38, 0xb78b80 21/21, 0x87c2a8 4/4, 0x87c2a4 4/4, 0x87c368 1/1.
- IAT (4-byte FirstThunk stride): 0x7e11f4=InitializeCriticalSection, 0x7e11e8=EnterCriticalSection, 0x7e11ec=LeaveCriticalSection, 0x7e11e4=DeleteCriticalSection.
- Bounded decodes: identity_lookup=46 insns, func_A_9601=58 insns, func_A_96a8=33 insns, func_A_9707=9 insns, sibling_teardown=33 insns.
- Cross-family instructions found: 0 (raw hits) + 0 (dataflow events).
- **Verdict: H2** — Every bounded instruction and every detail-classified raw hit references only one family; the families share the KERNEL32 critical-section IAT slots but no instruction crosses between the 0xb78a80/0xb78b80 and 0x87c2a8/0x87c2a4/0x87c368 address sets or indexed slots.
- Invariants: sha256_match=PASS, all_positive_control_bytes=PASS, all_raw_counts_match=PASS, all_windows_decoded=PASS, iat_4byte_stride_all=PASS, iat_names_resolved=PASS, fabricated_symbol_zero_hits=PASS, deadbeef_unmapped=PASS, plus_10000_reclassified=PASS, bss_claims_rejected=PASS, no_runtime_facts_claimed=PASS, write_scope_carda_only=PASS
- Outputs: `_r388/carda/result.json`, `_r388/carda/evidence.txt`.
