# R485 Card C · C11 twelve never-FAIL id current-state verification

## 1. Current on-disk status of the twelve C11 ids

Source: DISC_RECHECK.tsv (line numbers are physical file lines; line 1 is header).

| id | line | col7 status | product | expr |
|----|------|-------------|---------|------|
| 3 | 4 | SKIP | lead\next_re_20261117_r14\R17_R61_FACTINDEX_V58\anchor_check.txt | grep=池未加载\(未核验\)\s+0 |
| 4 | 5 | SKIP | lead\next_re_20261117_r14\R17_R61_FACTINDEX_V58\anchor_check.txt | grep=节号体例通过\s+15 |
| 11 | 12 | SKIP | lead\next_re_20261117_r14\_r38\checkC3_report.md | grep=控制组总判定：\*\*PASS |
| 12 | 13 | SKIP | lead\next_re_20261117_r14\_r38\checkC3_report.md | grep=闭集合声明（纪律\s*12①） |
| 13 | 14 | SKIP | lead\next_re_20261117_r14\_r38\checkC3.py | grep=控制组（四个子检查全都要） |
| 14 | 15 | SKIP | lead\next_re_20261117_r14\_r38\checkC3.py | grep=checkC3_report_FAIL\.md |
| 15 | 16 | SKIP | lead\next_re_20261117_r14\_r38\settle_iat.py | grepcount=所在节分布=3 |
| 17 | 18 | SKIP | lead\next_re_20261117_r14\R16_MEASURE_EVID675\mev675.py | grepcount=out_excl=2 |
| 22 | 23 | SKIP | lead\next_re_20261117_r14\R17_R84_T1_NARRATIVE\should_exclude.tsv | rows=1468 ✓(rows 1468 vs 1468) |
| 26 | 27 | SKIP | lead\next_re_20261117_r14\R17_R78_T1_RECLASS\files_tier_Cprime.tsv | rows=18712 ✓(rows 18712 vs 18712) |
| 27 | 28 | SKIP | lead\next_re_20261117_r14\R17_R81_T2_EVID\_verdicts.tsv | rows=1242 ✓(rows 1242 vs 1242) |
| 28 | 29 | SKIP | lead\next_re_20261117_r14\R17_R88_T1_SEMDEF\tier_final.tsv | rows=4518 ✓(rows 4518 vs 4518) |

Current C11 FAIL count: 0.
Ids 3,4,22,27,28 all currently FAIL: False.
Current gate FAIL line:   FAIL  C16b unpinned sections 3 > 2 (ids [770, 771, 772]): new sections must be pinned into C16_FLOORS deliberately, otherwise each new section silently acquires a permanent no-check ticket (same shape as claims-none) (C16b, not a C11 id).
C11 machine-check summary: NOTE  C11 col7 machine-check: ok=0 fail=0 frozen-unverifiable=12 claims-none=19
Live run: exit=1, stdout_sha256=0db69ce2bf2339389df26bbbb07fd2329f8d67c61f7d65dcbeba09eec94ecbd5, stderr_bytes=0.

## 2. Source branch trace

check_disc.py sha256 = 8a75e6a5b87592b4342c2073df05ec94c67c85d005cae9a004352799dfab31fc; 1923 lines.

- C11_LANDABLE at L357 defines the twelve ids: 3,4,11,12,13,14,15,17,22,26,27,28.
- C11B_PIN_GAP at L361 pins all twelve as claims-none gap ids.
- C11_FROZEN loaded from DISC_UNVERIFIABLE.tsv at L373-L390; FREEZE_SHA256 at L34.
- claims-none branch L400-L442: two reachable FAIL exits, R128 at L410-L427 (product carries self-description line) and R129 at L433-L440 (check expression no longer holds).
- claims-有 branch L443-L485: R87-T2 at L451-L459, R135 at L475-L480, generic no-valid-line at L481-L484.
- C18_VACUOUS at L1583-L1589 pins c11_ok=0, claims-有=12, frozen=12; L1606 pins claims-有 set equals frozen set. This makes the ok path structurally vacuous, but does not remove the claims-none FAIL branches.

Literal ids 1 through 12 on disk:

| id | DISC_RECHECK line | col7 status | in C11_LANDABLE | in C11_FROZEN |
|----|-------------------|-------------|-----------------|---------------|
| 1 | 2 | PASS-through-claim | False | True |
| 2 | 3 | PASS-through-claim | False | True |
| 3 | 4 | SKIP | True | False |
| 4 | 5 | SKIP | True | False |
| 5 | 6 | PASS-through-claim | False | True |
| 6 | 7 | PASS-through-claim | False | True |
| 7 | 8 | PASS-through-claim | False | True |
| 8 | 9 | PASS-through-claim | False | True |
| 9 | 10 | PASS-through-claim | False | True |
| 10 | 11 | PASS-through-claim | False | True |
| 11 | 12 | SKIP | True | False |
| 12 | 13 | SKIP | True | False |

C11_FROZEN ids: [1, 2, 5, 6, 7, 8, 9, 10, 18, 20, 24, 25]. These are the pass-through/frozen class: DISC_UNVERIFIABLE.tsv records them as structurally unverifiable (no self-produced credential possible), and the ok path is vacuous for them by C18 pinning.
Landable/frozen overlap: [] (empty means the two twelve-id sets are disjoint).

All twelve landable ids currently have col7=无, so they enter the claims-none branch and have two reachable FAIL branches each. None are 'never FAIL by construction' in the strict sense of having zero reachable FAIL branches.

## 3. Historical positive control

Artifact: _r293/r293z/cardB/tmp/mirror_hardlink/lead/next_re_20261117_r14/R17_R87_T2_EXEC/raw_output_A_gate.txt
Summary: NOTE  C11 col7 machine-check: ok=1 fail=5 frozen-unverifiable=11 claims-none=13
Recorded FAIL rows (five, exactly ids 3,4,22,27,28):
  FAIL  C11 id 3 claims recheck but has no valid self-description line (R4 at outside R055 window [2026-11-22T17:41:46+08:00, 2026-11-22T17:46)
  FAIL  C11 id 4 claims recheck but has no valid self-description line (R4 at outside R055 window [2026-11-22T17:41:46+08:00, 2026-11-22T17:46)
  FAIL  C11 id 22 claims recheck but has no valid self-description line (R4 at outside R055 window [2026-11-22T17:41:46+08:00, 2026-11-22T17:46)
  FAIL  C11 id 27 claims recheck but has no valid self-description line (R4 at outside R055 window [2026-11-22T17:41:46+08:00, 2026-11-22T17:46)
  FAIL  C11 id 28 claims recheck but has no valid self-description line (R4 at outside R055 window [2026-11-22T17:41:46+08:00, 2026-11-22T17:46)
Exact condition (CHECK_DISC L481-L484): claims-有 row whose product has no valid self-description line; verifier returned ok=False with detail of the form R4 at outside R055 window. Historical artifact R17_R87_T2_EXEC shows the five ids failing under that condition.
Second artifact A_positive_control carries the same five FAIL rows with a different ok/frozen split, confirming the mechanism is the claims-有 verifier path, not window sampling noise.

## 4. Controls

Positive control: id 3 (recheck-claim row, reachable FAIL branch at L481-L484), historical FAIL emitted in _r293/r293z/cardB/tmp/mirror_hardlink/lead/next_re_20261117_r14/R17_R87_T2_EXEC/raw_output_A_gate.txt.
Negative control: id 16 (not in C11_LANDABLE, not frozen), path lead/next_re_20261117_r14/DISC_RECHECK.tsv line 17, col7=无（仅立条当轮自带）, expr=grepcount=\*\*相同\*\*=3.
Both measured by this script; positive via artifact scan, negative via deterministic random selection from the non-C11, non-frozen row set with claims-none status.

## 5. Final verdict

- R137's '5 FAIL' for ids 3,4,22,27,28 is outdated relative to the current on-disk check_disc.py and DISC_RECHECK.tsv.
- Current state: zero C11 ids show FAIL. The only current FAIL is C16b (unpinned sections).
- The five ids are currently claims-none (R129 retracted their recheck claims because self-description lines were anachronistic). They are 'currently not FAIL' by data, not 'never FAIL by construction': each still has two reachable FAIL branches as claims-none.
- The twelve C11 landable ids are not structurally incapable of failing; they are claims-none rows with live R128/R129 exits. The structural vacuity pinned by C18 is specifically that C11 ok=0 and claims-有 equals the frozen set.
- Current artifacts contain result rows for all twelve landable ids (DISC_RECHECK.tsv lines 4,5,12,13,14,15,16,18,23,27,28,29). No missing rows.

## Self-check

- G1_check_disc_inventory: PASS — {"sha256": "8a75e6a5b87592b4342c2073df05ec94c67c85d005cae9a004352799dfab31fc", "lines": 1923, "expected_sha256": "8a75e6a5b87592b4342c2073df05ec94c67c85d005cae9a004352799dfab31fc"}
- G2_DISC_RECHECK_parse: PASS — {"header": ["纪律号", "节", "可执行判据（逐字截取）", "必查的现有数据锚", "产物路径", "校验式", "立条之后是否回跑过"], "data_rows": 31, "first_line": 2, "last_line": 32}
- G3_current_gate: PASS — {"exit_code": 1, "stdout_sha256": "0db69ce2bf2339389df26bbbb07fd2329f8d67c61f7d65dcbeba09eec94ecbd5", "stderr_bytes": 0, "c11_summary": "NOTE  C11 col7 machine-check: ok=0 fail=0 frozen-unverifiable=12 claims-none=19", "
- G5_positive_control: PASS — {"A_gate": {"exists": true, "path": "_r293/r293z/cardB/tmp/mirror_hardlink/lead/next_re_20261117_r14/R17_R87_T2_EXEC/raw_output_A_gate.txt", "c11_summary": "NOTE  C11 col7 machine-check: ok=1 fail=5 frozen-unverifiable=1
- G6_negative_control: PASS — {"id": 16, "path": "lead/next_re_20261117_r14/DISC_RECHECK.tsv", "line": 17, "col7": "无（仅立条当轮自带）", "expr": "grepcount=\\*\\*相同\\*\\*=3", "reason": "claims-none with expression covered by current C7 31/31 pass; not in C11

ALL_PASS: True
