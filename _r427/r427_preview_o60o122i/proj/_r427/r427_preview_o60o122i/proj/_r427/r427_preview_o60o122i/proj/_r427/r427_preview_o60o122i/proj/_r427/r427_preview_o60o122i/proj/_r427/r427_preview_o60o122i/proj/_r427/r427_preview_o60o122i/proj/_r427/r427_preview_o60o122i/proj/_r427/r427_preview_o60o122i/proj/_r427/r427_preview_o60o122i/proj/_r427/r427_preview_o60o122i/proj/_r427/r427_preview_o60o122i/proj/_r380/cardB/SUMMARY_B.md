# S380 R380 Card B - SUMMARY

- Role: executor, family hy4, provider magpie-anthropic, model work/cn:hy4flash-free.
- Requested budget: 80 turns. **Actual harness turns used: 20.**
- Target: `ra2bench/gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (matches card).
- Verdict: **H2 (shared global state)** - `Four ret-bounded functions (0x7cca34, 0x7ccb2e, 0x7ccf44, 0x7ccffc) with distinct stack-argument shapes all read/write the two BSS globals directly and none contains the four walker call sites 0x7cbdc4/0x7cbdd3/0x7cbe8b/0x7cbe9c or shows one consistent esi/edi object pointer, so shared global state (H2) is supported; H3 is excluded because all 39 raw dword occurrences were detail-decoded at resynchronized instruction starts.`

## Evidence
- PE sections verified: .text `[0x401000,0x7e038d)` raw `0x1000` size `0x3e0000`; .data `[0x812000,0xb79be4)` raw `0x412000` size `0x6c000`.
- `0xb78bac` and `0xb78bb0` are BSS: data-relative offsets `0x366bac`/`0x366bb0` exceed `SizeOfRawData=0x6c000`; no raw file bytes.
- Raw little-endian dword occurrences in .text: `0xb78bac` = 19, `0xb78bb0` = 20 (card floor 19/20 satisfied). All 39 were detail-decoded at resynchronized instruction starts.
- Four exact ret-bounded function groups: `0x7cca34` (2 accesses), `0x7ccb2e` (29), `0x7ccf44` (1), `0x7ccffc` (7). Distinct stack argument shapes; no consistent esi/edi owner object.
- Zero overlap with the four walker callers `0x7cbdc4/0x7cbdd3/0x7cbe8b/0x7cbe9c`; those four form verified E8 xrefs to `0x7cbed3` only.
- Direct E8/E9 xrefs: `0x7cca34` <- 1, `0x7ccb2e` <- 2, `0x7ccf44` <- 1, `0x7ccffc` <- 2. Symbols: zero exact-address hits everywhere; fabricated symbol zero hits.
- Controls: file_sha256=PASS, image_base=PASS, text_layout=PASS, data_layout=PASS, bss_0xb78bac_no_raw=PASS, bss_0xb78bb0_no_raw=PASS, raw_count_bac_ge_19=PASS, raw_count_bb0_ge_20=PASS, bytes16_0x7cbed3=PASS, bytes16_0x7cbdb8=PASS, bytes16_0x7cbe10=PASS
- Negative controls: plus_0x10000_rejected=PASS, deadbeef_unmapped=PASS, fabricated_symbol_zero_hits=PASS, raw_hit_requires_detail=PASS, mid_instruction_not_counted=PASS, no_runtime_order_claim=PASS
- Invariants all PASS: True

## Caveat
The prompt copy of the dispatch card listed an incorrect bytes16 value for `0x7cbe10`. The checked-in card (`lead/next_re_20261117_r14/_cards/S380-R380-B.md`) lists `016a00e80400000083c40cc357e89f00`, which matches the target image exactly (`016a00e80400000083c40cc357e89f00`). All controls derive directly from the raw file.

Artifacts: `_r380/cardB/result.json`, `_r380/cardB/evidence.txt`, `_r380/cardB/SUMMARY_B.md`.
