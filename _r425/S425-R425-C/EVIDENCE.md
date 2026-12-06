# S425-R425-C EVIDENCE — R14 新节 2.712 的 C16 重钉预演与门禁回归

- 任务编号：S425-R425-C（executor / hy4）
- 实际轮次：__FILL_FROM_DISPATCH__（主会话从调度结果回填）
- 耗时：25.00 s（脚本实测；调度工时口径由主会话回填）
- 是否 OVERTIME：__FILL_FROM_DISPATCH__（主会话从调度结果回填）
- 本轮未启动 gamemd.exe；未修改任何真实受保护文件；全部预演在 tempfile 临时目录副本内进行。

- 结论摘要：**H2 CONFIRMED (H1 falsified; H3 ruled out)**

===== 1) PROTECTED FILE BASELINE =====
| file | path | sha256 | bytes | CR count |
|---|---|---|---|---|
| check_disc.py | lead/next_re_20261117_r14/check_disc.py | 1b14d2b764d793b5e2b31f061f0992d43c4440d533fc5018e90ab38697c257e6 | 83084 | 0 |
| R14_COMMON.md | lead/next_re_20261117_r14/R14_COMMON.md | 410e79fc713c73cff39d5b7fa11c704cc0b90eae9da18d37161fe7d420b92a19 | 3687207 | 1081 |
| STATUS_BOARD.md | lead/next_re_20261117_r14/STATUS_BOARD.md | b27fd155512e05c570c37ca7f7562a627beb5f7ab034df1f58b69e44761dd41f | 42056 | 0 |
| BOARD_ARCHIVE.md | lead/next_re_20261117_r14/BOARD_ARCHIVE.md | 65fb4e582d7b0c8592f61d6f577c9b53247bba16e5fffd63a642772ab0acbc4c | 2493755 | 2952 |
| LEAD_LOCK | lead/LEAD_LOCK | 40c3f0bc6c2a3b0ae338db4e556803ad682fe5fb8e9c5a9e031b7cf2d2db4181 | 2707249 | 137 |
| GOAL_THREE_TARGETS_20261018.md | lead/GOAL_THREE_TARGETS_20261018.md | 6dd53612d90e32ffc2f9c9b814a5dc0070c4a2ac795d63aecc527f68cd6c7598 | 6492847 | 337 |

REAL GATE exit=0  FAIL_COUNT=0  exit lines=['[exit 0]']
REAL GATE FAIL lines: NONE
REAL GATE key NOTE lines (verbatim):
  NOTE  C7c vacuity pre-filter: 27 regex rows tested against empty string, 0 nullable (pinned 0)
  NOTE  C7d product/expression fingerprint ok: 31 rows, sha256=b07f46981eb34a22
  NOTE  C7b shape census: bytes==0, exists=0, grep==24, grepcount==3, none=0, rows==4 ; three of six shapes have ZERO rows (exists/bytes=/none are live code with no data behind them -- 31/31 passed MUST NOT be read as all shapes exercised)
  NOTE  C11b loadable-registry: declared=12 rows, gap(claims-none, can never FAIL)=12 ids=[3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]
  NOTE  C11 frozen-class registry loaded: 12 ids [1, 2, 5, 6, 7, 8, 9, 10, 18, 20, 24, 25] ; sha256=5fc21cfece52f1e4 OK
  NOTE  C11 col7 machine-check: ok=0 fail=0 frozen-unverifiable=12 claims-none=19
  NOTE  C16d floor-table pin: a85b6101a3a1cf4f (OK)
  NOTE  C16 per-section floors: 699 sections measured (pinned 698), hollow/deficient 0, missing 0, unpinned 0, min margin 0
  NOTE  C18 vacuity: C17 checked=0, C11 ok=0 pinned (claims-有==frozen==12, claims-none=19) -- zero is STRUCTURAL, not incidental
  NOTE  C19 fact-layer link (pointer-driven): 'lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' sha 54ba09d8 bytes 571709 ; facts_floors EXPECT_CUR/CUR_SHA256/TOTAL_BYTES all agree
  NOTE  C20 three-way ledger path (runner/facts/pointer): all three resolve to '/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' ; C19 pointer state='ok'
REAL GATE C19/C20 summary lines (verbatim):
  C19 fact-layer link: ok(54ba09d8/571709/R17_R131_FACTINDEX_V657)
  C20 three-way ledger path: ok(R17_R131_FACTINDEX_V657)

===== 2) C16_FLOORS BASELINE =====
C16_FLOORS count=698 ; normalized sha256=a85b6101a3a1cf4fd20a748105811a8ecc96de9764a05b5e91976e88ef54bd5d
registered sha=a85b6101a3a1cf4fd20a748105811a8ecc96de9764a05b5e91976e88ef54bd5d ; self-consistent=True
712 in table=False ; C16_UNPINNED_MAX=2
floor 710=2061 ; floor 711=1798
R14_COMMON ends with LF=True ; last 20 bytes repr='e、未整段 detail、无孤儿进程。\n'
sections(dict)=698 ; 2.710=2177B (floor 2061) ; 2.711=1798B (floor 1798, margin 0)

===== 3) PROPOSAL 2.712 + LAST-SECTION QUIRK =====
template body bytes (join by LF, no trailing LF)=899
template body bytes + trailing LF=900
template line count=7
template first line repr='## 2.712（2026-12-06 R425）0x47a9d0 返回值跨函数传播与 C16 新节重钉'
-- variant with_trailing_LF --
  2.711 bytes=1797 (was 1798; delta=-1) ; floor 711 pinned=1798 -> deficient=True
  2.712 measured floor=900 ; 2.710 unchanged=True
  naive new table count=699 ; naive new sha=edf61b255ed45ce4ad3de38da4c836a7a12365209795c76f49ec1162b0ccafe1
-- variant no_trailing_LF --
  2.711 bytes=1797 (was 1798; delta=-1) ; floor 711 pinned=1798 -> deficient=True
  2.712 measured floor=899 ; 2.710 unchanged=True
  naive new table count=699 ; naive new sha=27a6107131a504a1409ec138306c00f74a7068f2697d56fe83743d532a0168bf
-- corrected variant with_trailing_LF --
  floor 711 1798 -> 1797 ; floor 712=900 ; table count=699
  corrected C16_FLOORS_SHA256=ceca86cb6e88e4d4ea05c4c0925272e5670edb0d57a2851f63a3c727c27e512e
-- corrected variant no_trailing_LF --
  floor 711 1798 -> 1797 ; floor 712=899 ; table count=699
  corrected C16_FLOORS_SHA256=1afcdd344f0ec8dcdcde24675ba77c7db705375212c1fa20efc72be629b054fc

===== 4) PREVIEWS =====

---- PREVIEW proposed_naive (only 712 + sha) ----
tempdir=/home/t628/projects/ra2-campaign-forge/_r425/S425-R425-C/prev2_proposed_naive_c7onzkq2
exit=1  FAIL_COUNT=1  exit lines=['[exit 1] 1 FAIL']
FAIL lines (verbatim):
  FAIL  C16 section(s) hollowed out (body below per-section floor): [(711, 1797, 1798)] (a section must not lose more than half its pinned body; if a section legitimately shrank, re-pin C16_FLOORS deliberately)
key NOTE lines (verbatim):
  NOTE  C7c vacuity pre-filter: 27 regex rows tested against empty string, 0 nullable (pinned 0)
  NOTE  C7d product/expression fingerprint ok: 31 rows, sha256=b07f46981eb34a22
  NOTE  C7b shape census: bytes==0, exists=0, grep==24, grepcount==3, none=0, rows==4 ; three of six shapes have ZERO rows (exists/bytes=/none are live code with no data behind them -- 31/31 passed MUST NOT be read as all shapes exercised)
  NOTE  C11b loadable-registry: declared=12 rows, gap(claims-none, can never FAIL)=12 ids=[3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]
  NOTE  C11 frozen-class registry loaded: 12 ids [1, 2, 5, 6, 7, 8, 9, 10, 18, 20, 24, 25] ; sha256=5fc21cfece52f1e4 OK
  NOTE  C11 col7 machine-check: ok=0 fail=0 frozen-unverifiable=12 claims-none=19
  NOTE  C16d floor-table pin: edf61b255ed45ce4 (OK)
  NOTE  C16 per-section floors: 700 sections measured (pinned 699), hollow/deficient 1, missing 0, unpinned 0, min margin -1
  NOTE  C18 vacuity: C17 checked=0, C11 ok=0 pinned (claims-有==frozen==12, claims-none=19) -- zero is STRUCTURAL, not incidental
  NOTE  C19 fact-layer link (pointer-driven): 'lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' sha 54ba09d8 bytes 571709 ; facts_floors EXPECT_CUR/CUR_SHA256/TOTAL_BYTES all agree
  NOTE  C20 three-way ledger path (runner/facts/pointer): all three resolve to '/home/t628/projects/ra2-campaign-forge/_r425/S425-R425-C/prev2_proposed_naive_c7onzkq2/lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' ; C19 pointer state='ok'
C19/C20 summary lines (verbatim):
  C19 fact-layer link: ok(54ba09d8/571709/R17_R131_FACTINDEX_V657)
  C20 three-way ledger path: ok(R17_R131_FACTINDEX_V657)

---- PREVIEW neg_floor_712_minus_1 ----
tempdir=/home/t628/projects/ra2-campaign-forge/_r425/S425-R425-C/prev2_neg_floor_712_minus_1_pnqyeywh
exit=1  FAIL_COUNT=2  exit lines=['[exit 1] 2 FAIL']
FAIL lines (verbatim):
  FAIL  C16d floor table TAMPERED: sha256 27a6107131a504a1 != registered edf61b255ed45ce4 (editing a single floor requires re-pinning this constant deliberately; that is the point)
  FAIL  C16 section(s) hollowed out (body below per-section floor): [(711, 1797, 1798)] (a section must not lose more than half its pinned body; if a section legitimately shrank, re-pin C16_FLOORS deliberately)
key NOTE lines (verbatim):
  NOTE  C7c vacuity pre-filter: 27 regex rows tested against empty string, 0 nullable (pinned 0)
  NOTE  C7d product/expression fingerprint ok: 31 rows, sha256=b07f46981eb34a22
  NOTE  C7b shape census: bytes==0, exists=0, grep==24, grepcount==3, none=0, rows==4 ; three of six shapes have ZERO rows (exists/bytes=/none are live code with no data behind them -- 31/31 passed MUST NOT be read as all shapes exercised)
  NOTE  C11b loadable-registry: declared=12 rows, gap(claims-none, can never FAIL)=12 ids=[3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]
  NOTE  C11 frozen-class registry loaded: 12 ids [1, 2, 5, 6, 7, 8, 9, 10, 18, 20, 24, 25] ; sha256=5fc21cfece52f1e4 OK
  NOTE  C11 col7 machine-check: ok=0 fail=0 frozen-unverifiable=12 claims-none=19
  NOTE  C16d floor-table pin: 27a6107131a504a1 (TAMPERED)
  NOTE  C16 per-section floors: 700 sections measured (pinned 699), hollow/deficient 1, missing 0, unpinned 0, min margin -1
  NOTE  C18 vacuity: C17 checked=0, C11 ok=0 pinned (claims-有==frozen==12, claims-none=19) -- zero is STRUCTURAL, not incidental
  NOTE  C19 fact-layer link (pointer-driven): 'lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' sha 54ba09d8 bytes 571709 ; facts_floors EXPECT_CUR/CUR_SHA256/TOTAL_BYTES all agree
  NOTE  C20 three-way ledger path (runner/facts/pointer): all three resolve to '/home/t628/projects/ra2-campaign-forge/_r425/S425-R425-C/prev2_neg_floor_712_minus_1_pnqyeywh/lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' ; C19 pointer state='ok'
C19/C20 summary lines (verbatim):
  C19 fact-layer link: ok(54ba09d8/571709/R17_R131_FACTINDEX_V657)
  C20 three-way ledger path: ok(R17_R131_FACTINDEX_V657)

---- PREVIEW neg_sha_zero ----
tempdir=/home/t628/projects/ra2-campaign-forge/_r425/S425-R425-C/prev2_neg_sha_zero_uzxr_g0k
exit=1  FAIL_COUNT=2  exit lines=['[exit 1] 2 FAIL']
FAIL lines (verbatim):
  FAIL  C16d floor table TAMPERED: sha256 edf61b255ed45ce4 != registered 0000000000000000 (editing a single floor requires re-pinning this constant deliberately; that is the point)
  FAIL  C16 section(s) hollowed out (body below per-section floor): [(711, 1797, 1798)] (a section must not lose more than half its pinned body; if a section legitimately shrank, re-pin C16_FLOORS deliberately)
key NOTE lines (verbatim):
  NOTE  C7c vacuity pre-filter: 27 regex rows tested against empty string, 0 nullable (pinned 0)
  NOTE  C7d product/expression fingerprint ok: 31 rows, sha256=b07f46981eb34a22
  NOTE  C7b shape census: bytes==0, exists=0, grep==24, grepcount==3, none=0, rows==4 ; three of six shapes have ZERO rows (exists/bytes=/none are live code with no data behind them -- 31/31 passed MUST NOT be read as all shapes exercised)
  NOTE  C11b loadable-registry: declared=12 rows, gap(claims-none, can never FAIL)=12 ids=[3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]
  NOTE  C11 frozen-class registry loaded: 12 ids [1, 2, 5, 6, 7, 8, 9, 10, 18, 20, 24, 25] ; sha256=5fc21cfece52f1e4 OK
  NOTE  C11 col7 machine-check: ok=0 fail=0 frozen-unverifiable=12 claims-none=19
  NOTE  C16d floor-table pin: edf61b255ed45ce4 (TAMPERED)
  NOTE  C16 per-section floors: 700 sections measured (pinned 699), hollow/deficient 1, missing 0, unpinned 0, min margin -1
  NOTE  C18 vacuity: C17 checked=0, C11 ok=0 pinned (claims-有==frozen==12, claims-none=19) -- zero is STRUCTURAL, not incidental
  NOTE  C19 fact-layer link (pointer-driven): 'lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' sha 54ba09d8 bytes 571709 ; facts_floors EXPECT_CUR/CUR_SHA256/TOTAL_BYTES all agree
  NOTE  C20 three-way ledger path (runner/facts/pointer): all three resolve to '/home/t628/projects/ra2-campaign-forge/_r425/S425-R425-C/prev2_neg_sha_zero_uzxr_g0k/lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' ; C19 pointer state='ok'
C19/C20 summary lines (verbatim):
  C19 fact-layer link: ok(54ba09d8/571709/R17_R131_FACTINDEX_V657)
  C20 three-way ledger path: ok(R17_R131_FACTINDEX_V657)

---- PREVIEW corrected_with_trailing_LF (711->1797, 712=900) ----
tempdir=/home/t628/projects/ra2-campaign-forge/_r425/S425-R425-C/prev2_corrected_with_trailing_LF_p575szbd
exit=0  FAIL_COUNT=0  exit lines=['[exit 0]']
FAIL lines (verbatim):
  NONE
key NOTE lines (verbatim):
  NOTE  C7c vacuity pre-filter: 27 regex rows tested against empty string, 0 nullable (pinned 0)
  NOTE  C7d product/expression fingerprint ok: 31 rows, sha256=b07f46981eb34a22
  NOTE  C7b shape census: bytes==0, exists=0, grep==24, grepcount==3, none=0, rows==4 ; three of six shapes have ZERO rows (exists/bytes=/none are live code with no data behind them -- 31/31 passed MUST NOT be read as all shapes exercised)
  NOTE  C11b loadable-registry: declared=12 rows, gap(claims-none, can never FAIL)=12 ids=[3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]
  NOTE  C11 frozen-class registry loaded: 12 ids [1, 2, 5, 6, 7, 8, 9, 10, 18, 20, 24, 25] ; sha256=5fc21cfece52f1e4 OK
  NOTE  C11 col7 machine-check: ok=0 fail=0 frozen-unverifiable=12 claims-none=19
  NOTE  C16d floor-table pin: ceca86cb6e88e4d4 (OK)
  NOTE  C16 per-section floors: 700 sections measured (pinned 699), hollow/deficient 0, missing 0, unpinned 0, min margin 0
  NOTE  C18 vacuity: C17 checked=0, C11 ok=0 pinned (claims-有==frozen==12, claims-none=19) -- zero is STRUCTURAL, not incidental
  NOTE  C19 fact-layer link (pointer-driven): 'lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' sha 54ba09d8 bytes 571709 ; facts_floors EXPECT_CUR/CUR_SHA256/TOTAL_BYTES all agree
  NOTE  C20 three-way ledger path (runner/facts/pointer): all three resolve to '/home/t628/projects/ra2-campaign-forge/_r425/S425-R425-C/prev2_corrected_with_trailing_LF_p575szbd/lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' ; C19 pointer state='ok'
C19/C20 summary lines (verbatim):
  C19 fact-layer link: ok(54ba09d8/571709/R17_R131_FACTINDEX_V657)
  C20 three-way ledger path: ok(R17_R131_FACTINDEX_V657)

---- PREVIEW corrected_no_trailing_LF (711->1797, 712=899) ----
tempdir=/home/t628/projects/ra2-campaign-forge/_r425/S425-R425-C/prev2_corrected_no_trailing_LF_9xwtnb3k
exit=0  FAIL_COUNT=0  exit lines=['[exit 0]']
FAIL lines (verbatim):
  NONE
key NOTE lines (verbatim):
  NOTE  C7c vacuity pre-filter: 27 regex rows tested against empty string, 0 nullable (pinned 0)
  NOTE  C7d product/expression fingerprint ok: 31 rows, sha256=b07f46981eb34a22
  NOTE  C7b shape census: bytes==0, exists=0, grep==24, grepcount==3, none=0, rows==4 ; three of six shapes have ZERO rows (exists/bytes=/none are live code with no data behind them -- 31/31 passed MUST NOT be read as all shapes exercised)
  NOTE  C11b loadable-registry: declared=12 rows, gap(claims-none, can never FAIL)=12 ids=[3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]
  NOTE  C11 frozen-class registry loaded: 12 ids [1, 2, 5, 6, 7, 8, 9, 10, 18, 20, 24, 25] ; sha256=5fc21cfece52f1e4 OK
  NOTE  C11 col7 machine-check: ok=0 fail=0 frozen-unverifiable=12 claims-none=19
  NOTE  C16d floor-table pin: 1afcdd344f0ec8dc (OK)
  NOTE  C16 per-section floors: 700 sections measured (pinned 699), hollow/deficient 0, missing 0, unpinned 0, min margin 0
  NOTE  C18 vacuity: C17 checked=0, C11 ok=0 pinned (claims-有==frozen==12, claims-none=19) -- zero is STRUCTURAL, not incidental
  NOTE  C19 fact-layer link (pointer-driven): 'lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' sha 54ba09d8 bytes 571709 ; facts_floors EXPECT_CUR/CUR_SHA256/TOTAL_BYTES all agree
  NOTE  C20 three-way ledger path (runner/facts/pointer): all three resolve to '/home/t628/projects/ra2-campaign-forge/_r425/S425-R425-C/prev2_corrected_no_trailing_LF_9xwtnb3k/lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' ; C19 pointer state='ok'
C19/C20 summary lines (verbatim):
  C19 fact-layer link: ok(54ba09d8/571709/R17_R131_FACTINDEX_V657)
  C20 three-way ledger path: ok(R17_R131_FACTINDEX_V657)

---- PREVIEW corrected_neg_sha_zero (control) ----
tempdir=/home/t628/projects/ra2-campaign-forge/_r425/S425-R425-C/prev2_corrected_neg_sha_zero_b5cibu_u
exit=1  FAIL_COUNT=1  exit lines=['[exit 1] 1 FAIL']
FAIL lines (verbatim):
  FAIL  C16d floor table TAMPERED: sha256 ceca86cb6e88e4d4 != registered 0000000000000000 (editing a single floor requires re-pinning this constant deliberately; that is the point)
key NOTE lines (verbatim):
  NOTE  C7c vacuity pre-filter: 27 regex rows tested against empty string, 0 nullable (pinned 0)
  NOTE  C7d product/expression fingerprint ok: 31 rows, sha256=b07f46981eb34a22
  NOTE  C7b shape census: bytes==0, exists=0, grep==24, grepcount==3, none=0, rows==4 ; three of six shapes have ZERO rows (exists/bytes=/none are live code with no data behind them -- 31/31 passed MUST NOT be read as all shapes exercised)
  NOTE  C11b loadable-registry: declared=12 rows, gap(claims-none, can never FAIL)=12 ids=[3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]
  NOTE  C11 frozen-class registry loaded: 12 ids [1, 2, 5, 6, 7, 8, 9, 10, 18, 20, 24, 25] ; sha256=5fc21cfece52f1e4 OK
  NOTE  C11 col7 machine-check: ok=0 fail=0 frozen-unverifiable=12 claims-none=19
  NOTE  C16d floor-table pin: ceca86cb6e88e4d4 (TAMPERED)
  NOTE  C16 per-section floors: 700 sections measured (pinned 699), hollow/deficient 0, missing 0, unpinned 0, min margin 0
  NOTE  C18 vacuity: C17 checked=0, C11 ok=0 pinned (claims-有==frozen==12, claims-none=19) -- zero is STRUCTURAL, not incidental
  NOTE  C19 fact-layer link (pointer-driven): 'lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' sha 54ba09d8 bytes 571709 ; facts_floors EXPECT_CUR/CUR_SHA256/TOTAL_BYTES all agree
  NOTE  C20 three-way ledger path (runner/facts/pointer): all three resolve to '/home/t628/projects/ra2-campaign-forge/_r425/S425-R425-C/prev2_corrected_neg_sha_zero_b5cibu_u/lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' ; C19 pointer state='ok'
C19/C20 summary lines (verbatim):
  C19 fact-layer link: ok(54ba09d8/571709/R17_R131_FACTINDEX_V657)
  C20 three-way ledger path: ok(R17_R131_FACTINDEX_V657)

===== 5) CONCLUSION =====
naive (only 712+sha) exit=0/FAIL=0 : False
corrected (711 floor lowered) both variants exit=0/FAIL=0 : True
negative floor-1 shows C16d TAMPERED : True
negative sha-zero shows C16d TAMPERED : True
corrected negative sha-zero shows C16d TAMPERED : True
VERDICT = H2 CONFIRMED (H1 falsified; H3 ruled out)
REASON: 2.711 was the last section; C16 split("\n") gives it a +1 trailing-empty byte. Appending 2.712 makes 2.711 non-last -> measured 1797 < pinned 1798 -> hollowed FAIL. No other gate check changed (naive preview had exactly 1 FAIL), so H3 is ruled out.

MAIN SESSION WRITE GUIDANCE (choose the variant matching the actual trailing LF of the appended file):
  variant with_trailing_LF : floor711=1797 (was 1798) ; floor712=900 ; new C16_FLOORS_SHA256=ceca86cb6e88e4d4ea05c4c0925272e5670edb0d57a2851f63a3c727c27e512e ; table count=699
  variant no_trailing_LF : floor711=1797 (was 1798) ; floor712=899 ; new C16_FLOORS_SHA256=1afcdd344f0ec8dcdcde24675ba77c7db705375212c1fa20efc72be629b054fc ; table count=699
  RECOMMENDED (file style: every line ends LF) = with_trailing_LF: floor711=1797, floor712=900, sha=ceca86cb6e88e4d4ea05c4c0925272e5670edb0d57a2851f63a3c727c27e512e
EXPECTED GATE OUTPUT after correct real write: exit=0 ; FAIL_COUNT=0 ; C16d OK ; C16 sections 700 measured / 699 pinned / hollow 0 / missing 0 / unpinned 0 ; C19/C20 ok (V657)

===== 6) POSITIVE/NEGATIVE CONTROLS (same command) =====
positive baseline FAIL_COUNT=0 (must 0)
positive corrected C16d OK (both variants)=True (must True)
negative wrong-floor FAIL=True / C16d TAMPERED=True (must True/True)
negative wrong-sha FAIL=True / C16d TAMPERED=True (must True/True)
NOTE: negative controls are control only, not business facts.

ELAPSED_SECONDS=25.00
ROUND_COUNT_PLACEHOLDER=__FILL_FROM_DISPATCH__
OVERTIME_PLACEHOLDER=__FILL_FROM_DISPATCH__
