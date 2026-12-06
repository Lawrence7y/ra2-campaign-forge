# S399 R399 Card B - SUMMARY

- SHA256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (match=True)
- Sections: `.text` va=0x401000 raw=0x1000 rsize=0x3e0000; `.data` va=0x812000 raw=0x412000 rsize=0x6c000
- Harness turns used: 10
- AND `83e6f0` .text hits (5): 0x7c94a7, 0x7cffe5, 0x7d0fee, 0x7d1040, 0x7d3391

## Verdict: H1

**Distinguishing observation:** After the AND esi is only pushed as successive stack arguments to two calls (0x7e12a4 / 0x7e1278) with no memory dereference and no scaled index, and at site B it is range-checked (cmp esi,-0x20) like a bounded size - length/count alignment, not pointer or index.

Class tally of esi reads after each AND: `{"arithmetic": 2, "push": 4, "call_argument": 3, "compare_test": 1, "branch_bound": 1}`

## Two sites
- Site A: add=0x7d103d and=0x7d1040 zero_test=0x7d1035 seed_delta=0; printable strings=['wBVSP', '_^[]', 'uFWWj', '"WWSh', '9} u', 'E WW']
- Site B: add=0x7d338e and=0x7d3391 zero_test=0x7d3387 seed_delta=0; printable strings=['u+Vj', 'SVWj', '0B=H']

## Controls
- hash_match: **PASS**
- image_base_match: **PASS**
- text_section_match: **PASS**
- data_section_match: **PASS**
- five_and_hits_found: **PASS**
- site_A_aligned: **PASS**
- site_A_zero_test_found: **PASS**
- site_A_detail_aligned: **PASS**
- site_B_aligned: **PASS**
- site_B_zero_test_found: **PASS**
- site_B_detail_aligned: **PASS**
- no_fabricated_token: **PASS**
- windows_distinct: **PASS**
- exact_bytes_all_match: **PASS**

## Symbol token counts
- `7d1040`: 0
- `7d3391`: 0
- `7d103d`: 0
- `7d338e`: 0
- `ZZZ_NO_SUCH_399_B`: 0

Artifacts: `result.json`, `evidence.txt`, `SUMMARY_B.md` under `_r399/cardb/`.
