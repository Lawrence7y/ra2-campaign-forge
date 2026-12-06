# R367 Card A - residual COL structure classification

**VERDICT: H3**

## Reason

43/88 records fall in a recorded COL neighborhood (|X-C|<=64) without a bases-linked owner or an in-neighborhood raw xref, or have >1 xref outside, so the exact rules yield a majority inconclusive; 6 embedded, 39 separate.

## Exact observed numbers

- Input hashes: symbols.json `4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688`; gamemd.exe `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- Image base `0x00400000`; capstone 5.0.7; pefile 2024.8.26
- Recomputed from disk: raw=988, parseable=954, mapped-valid=954, vt-4==col=866, col+12==td=954, td+0==vft=954, H2 pass (triple)=866, chain pass=954, residual=88, failing-chain=0
- Denominator assertion 866+88+0==954: True
- X in 64-byte recorded COL neighborhood: 48/88; base resolves owner: 6/88; X==vtable-4: 0/88
- Raw xrefs: 88 records, 94 total LE32 hits, 0 hits inside a COL neighborhood
- Classification: embedded(H1)=6, separate(H2)=39, inconclusive(H3)=43
- Self tests: 11/11 pass; all_pass=True

## Neighborhood convention

`64-byte neighborhood of col_va C` is implemented as `abs(VA - C) <= 64`, symmetric around the anchor. Evidence.txt also reports +/-32, forward-only, and backward-only sensitivity counts. All rules use exact integer equality and pefile VA mapping; no symbol-name guessing and no dynamic inference.

## Artifacts

- `_r367/cardA/verify_residual_structure.py`
- `_r367/cardA/evidence.txt`
- `_r367/cardA/residual_structure.json`
- `_r367/cardA/report.md`

Actual turns used: 21
