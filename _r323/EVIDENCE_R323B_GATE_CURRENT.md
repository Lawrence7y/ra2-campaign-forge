# R323B Lead Gate Current-Version Blind Spot Recompute

## Question and discriminator
Question: can the current check_disc.py detect that a higher-numbered FACT_INDEX version directory exists while the pointer still names an older version?
Discriminator: compare version enumeration in the checker and its two pointer consumers against the actual on-disk set of version directories, plus C20 implementation anchors.

## Measured evidence
- Canonical checker lead/next_re_20261117_r14/check_disc.py, lines 1412-1442 explicitly document the blind spot: C20 proves three paths agree, but none of the three scripts enumerates version directories; creating a higher version directory without pointer changes keeps check_disc exit 0 and C19/C20 green. The comments state os.listdir version-directory call count is 0.
- C20 anchors: line 1412 header; line 1443 C20_GR = _r161/gate_runner.py; lines 1446 onwards _c20_ast_ledger. C20 is AST path-consistency, not recency.
- _r161/gate_runner.py line 51 LEDGER uses R17_R131_FACTINDEX_V657. _r160/facts_floors.py line 46 EXPECT_CUR uses the same V657; line 55 CUR_SHA256 is 54ba09d84e44136f661a5d904a11ddd864629cd3302176f8bff8621babd0c1ef; line 56 TOTAL_BYTES is 571709.
- Canonical pointer FACT_INDEX_CURRENT.md also names V657 and the same sha. sha256 pointer file f766fb19d1a7e45d7768fe85a00a8b15512cde2650d32753d99d453c1b255bab.
- Actual on-disk version directories include at least R17_R131_FACTINDEX_V658 with sha 55b3474984efeed9, a higher number than the pointer's V657. This is a live instance of the documented blind spot: directory-before-pointer upgrade order is visible on disk but C20 style checks report path agreement only.
- Proposed mechanical criterion compatible with directory-before-pointer upgrades: classify pointer state as pending when max(version dirs) > pointer version AND pointed file hash matches pointer sha AND no marker file in the newer dir asserts readiness; classify as inconsistent when max(version dirs) > pointer version AND pointed file hash or TOTAL_BYTES no longer matches; classify as current when max(version dirs) equals pointer version and pointed file hash matches. This distinguishes a legitimate staged upgrade from a broken pointer without guessing which file is intended.

## Controls and conclusion
- Positive control: V657 exists and its file hash matches pointer and facts_floors constants.
- Negative control: V658 exists with a different hash and is not referenced by pointer; path-agreement checks alone cannot see it.
- Conclusion: H1 for presence of the blind spot and H1 for the need for a staged-upgrade-aware criterion. C20 realpath/inode is not implemented in the canonical checker: textual search found zero realpath, inode, os.path.samefile and st_ino occurrences. C7 is implemented as content regex or count checks around lines 148-175, not as a natural-true-line finder for the three dead branches; that remains an unachieved item.
