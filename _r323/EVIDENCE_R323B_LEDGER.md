# R323B Lead Ledger Present-State Recompute

## Question and discriminator
Question: can F23 and F35 grades be raised from present canonical inputs, and can the historical 86.19 percent value be recomputed now?
Discriminator: current pointer's version directory and file hash, plus presence or absence of coverage.tsv and function_atlas.tsv in the repository.

## Measured evidence
- Canonical pointer at audit time: lead/next_re_20261117_r14/FACT_INDEX_CURRENT.md named version directory R17_R131_FACTINDEX_V657, relative path lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv, sha256 54ba09d84e44136f661a5d904a11ddd864629cd3302176f8bff8621babd0c1ef, size 571709 bytes, 76 text lines.
- A higher unpointed version directory R17_R131_FACTINDEX_V658 exists with 572925 bytes, sha256 55b3474984efeed914e915f39eda4a208a9e45e725b4ee7dfec04f9da5ef6dac, 75 text lines. The delegated ledger card treated V658 as current by maximum-version heuristic; this lead recompute keeps V657 as canonical because pointer and facts_floors still name V657. This disagreement is itself the current-version blind spot, not a reason to guess.
- F23 grade is 未取得; F35 grade is [流程]. Same grades in V655, V656, V657 and V658, so the newest unpointed version does not silently change these grades.
- Repo-wide search found coverage.tsv count 0 and function_atlas.tsv count 0. Therefore F23 five numbers and the F35 denominator cannot be recomputed or backfilled from present readable inputs.
- The 86.19 string appears 9 times in V657 body text. The delegated card cites _r136/r136b_bounds_backed.py as three-implementation evidence that 99.992 percent (1,392,481/1,392,592) of bounds addresses have byte correspondence and only 111 misses are previous-instruction-start plus 1..8; this lead pass did not rerun that three-implementation script, so keep 86.19 as historical and treat the 99.992 percent claim as delegated, pending a dedicated replay.
- The current body statements for F24 and F29 remain snapshot claims with explicit scope: F24 R_OK 863/1654 = 52.18 percent upper bound, R_TRACE_ONLY 791, main cite 24,723 files / 1,589,964,358 bytes; F29 77 factory tables, 63/77 = 81.82 percent byte-identical stubs and 64/77 = 83.12 percent effective stubs. Those body values were not recomputed in this lead pass because the primary dumps are not present in the canonical repo; no cross-family correction is made here.

## Controls and conclusion
- Positive control: pointer hashes match the pointed file hash.
- Negative control: no coverage.tsv or function_atlas.tsv exists, so any backfill would be estimation, which is prohibited.
- Conclusion: keep F23 at 未取得 and F35 at [流程] until readable primary inputs exist. Keep 86.19 percent as historical value. F24/F29 body precision audit remains delegated and is not settled by lead alone.
