# R365 Card A - MSVC RTTI layout audit

## VERDICT

**H2**

## Reason

All 954 parseable records were PE-mapped and byte-compared. H2 chain vt-4==COL, COL+12==TD, TD+0==type_info_vftable holds for 866/954 (90.7757%); the residual 88 records still satisfy COL+12==TD and TD+0==vftable but point vt-4 at another COL-like address. Conventional H1 overlap vt-8==COL AND vt-4==TD holds for 0/954 (0.0000%), and vt-8==COL holds for 0 records. The indirect MSVC layout is the dominant realized form; the residual subgroup prevents a claim of universality.

Static evidence only. `gamemd.exe` was not launched; every number below was recomputed from `symbols.json` and the PE bytes with exact integer comparisons.

## Exact observed numbers

- symbols.json sha256: `4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688`
- gamemd.exe sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- PE image base: `0x00400000`; symbols image base: `0x00400000`
- shared type_info vftable VA: `0x007F9594`; signature dword: `0x56413F2E`
- class records: total 988, parseable 954, mapped/valid 954, invalid-or-unmapped 34, relation-read failures 0
- H2 chain (vt-4==COL AND COL+12==TD AND TD+0==vftable): 866/954 = 90.7757%
- H1 overlap (vt-8==COL AND vt-4==TD): 0/954 = 0.0000%

| relation | count | percent |
|---|---:|---:|
| `vt_minus_4_eq_col` | 866 | 90.7757% |
| `vt_minus_4_eq_td` | 0 | 0.0000% |
| `vt_minus_8_eq_col` | 0 | 0.0000% |
| `col_plus_12_eq_td` | 954 | 100.0000% |
| `td_plus_0_eq_vftable` | 954 | 100.0000% |
| `td_plus_8_eq_signature` | 952 | 99.7904% |
| `vt_minus_8_eq_col_minus_4` | 0 | 0.0000% |
| `vt_minus_8_eq_col_plus_16` | 0 | 0.0000% |
| `vt_minus_8_eq_td_plus_16` | 0 | 0.0000% |
| `vt_minus_8_in_text` | 790 | 82.8092% |
| `vt_minus_8_eq_zero` | 4 | 0.4193% |

Self tests: mapping acceptance/rejection True, byte-dword roundtrip True, positive control True, fake-key negative control True, percentage denominator True, capstone 5.0.7 (arity 4, detail unused).

## Artifact paths

- `/home/t628/projects/ra2-campaign-forge/_r365/cardA/verify_rtti_layout.py`
- `/home/t628/projects/ra2-campaign-forge/_r365/cardA/evidence.txt`
- `/home/t628/projects/ra2-campaign-forge/_r365/cardA/rtti_layout.json`
- `/home/t628/projects/ra2-campaign-forge/_r365/cardA/report.md`

Raw-hit classification: `structural-slot` marks the exact dumped metadata dwords; `.text` hits are code references; `.rdata`/`.data` hits outside those slots are ambiguous data references. No run-time identity is inferred.

## Turns used

Actual turns used: 12
