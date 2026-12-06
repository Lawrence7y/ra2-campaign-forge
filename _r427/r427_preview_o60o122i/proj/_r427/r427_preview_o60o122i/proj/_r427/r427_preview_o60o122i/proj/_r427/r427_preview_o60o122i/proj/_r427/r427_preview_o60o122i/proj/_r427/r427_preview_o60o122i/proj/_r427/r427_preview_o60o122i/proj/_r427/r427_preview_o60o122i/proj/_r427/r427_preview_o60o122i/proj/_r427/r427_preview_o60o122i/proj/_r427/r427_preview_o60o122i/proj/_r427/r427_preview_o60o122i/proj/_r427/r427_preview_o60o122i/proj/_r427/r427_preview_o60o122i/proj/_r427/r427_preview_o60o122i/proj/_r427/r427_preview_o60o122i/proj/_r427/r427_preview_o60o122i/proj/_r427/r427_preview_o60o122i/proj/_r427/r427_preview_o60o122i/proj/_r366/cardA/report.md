# R366 Card A - residual COL aliases

**VERDICT: H3**

## Reason

0 of 88 residual vt-4 dwords equal any recorded col_va, but 88/88 satisfy the COL-shaped chain (X+12 == a recorded td and td+0 == type_info_vftable): unrecorded COL-like structures, not aliases

## Exact observed numbers

- Input hashes: symbols.json `4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688`; gamemd.exe `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- Raw class records: 988; parseable vt/col/td: 954; mapped-valid: 954; failing-chain: 0
- R365 equality recomputation: vt-4==col 866; col+12==td 954; td+0==vftable 954; triple overlap 866
- Residual (chain pass, vt-4 fail): 88; distinct target dwords: 88
- Target membership: all-valid COL set 0/88; H2-pass COL set 0/88; all-parseable COL set 0/88
- Target structural chain: X+12==recorded td 88/88; td+0==vftable 88/88; both 88/88; unmapped 0
- Self tests: 6 total, all pass = True; capstone 5.0.7

## Interpretation

The residual vt-4 dwords are COL-shaped but not recorded in `symbols.json`. They satisfy the same structural chain as recorded COLs, so they are unrecorded COL-like structures (H3 orphan), not aliases of another recorded class COL. Raw dword hits are static byte matches only; no run-time identity is asserted.

## Artifacts

- `_r366/cardA/verify_residual_col.py`
- `_r366/cardA/evidence.txt`
- `_r366/cardA/residual_col.json`
- `_r366/cardA/report.md`

Actual turns used: 13
