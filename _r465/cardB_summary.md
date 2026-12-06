# S465-R465-B card B - recomputable summary

All numbers below were measured in the single evidence run; see cardB_evidence.txt verbatim.

## Scope / integrity
- Role: executor, family hy4, provider magpie-anthropic, model work/cn:hy4flash-free.
- Writes: only `_r465/cardB_evidence.txt` and `_r465/cardB_summary.md` (+ this helper script).
- Read-only: check_disc.py / DISC_RECHECK.tsv / DISC_UNVERIFIABLE.tsv / R14_COMMON.md /
  FACT_INDEX.tsv / gate constants / four-piece files NOT modified.
- pre/post sha256+lines+bytes identical: True

## 1. File hashes and gate state
| file | sha256 | lines | bytes |
|---|---|---|---|
| check_disc.py | ab2d60f0ad49f4fb4b86baae33385b6e1cbb2fdcdbf32c8f6ba89db94fa77dc4 | 1905 | 83690 |
| DISC_RECHECK.tsv | 31bdf1642bd8d10ed7ae9d310bc88242474f14c5dee39e5f214c8b5d43082314 | 32 | 10777 |
| DISC_UNVERIFIABLE.tsv | 5fc21cfece52f1e44525d9510c4cd2a6a08172c2b134be4686008355c4bf7f61 | 13 | 3014 |

- gate exit code: 0 (R137 "five FAIL" is stale).
- Gate NOTE lines captured for C7/C11/C11b/C12/C18/C20: see evidence section 1.

## 2-3. Native run_expr + controls (7 ids: 11 12 13 14 15 17 26)
- POS (native AST-extracted `run_expr` on current product): 7/7 True.
- NEG-A (product emptied, expr unchanged): 7/7 False.
- NEG-B (expr replaced by guaranteed-absent sentinel, product unchanged): 7/7 False.
- Therefore all 7 expressions are non-vacuous and sensitive to product content.
- Per-id product/expr/col7/exists/bytes/lines/first-2-hits: evidence section 2.
- Existing self-description lines for these disciplines: {11: 0, 12: 0, 13: 0, 14: 0, 15: 0, 17: 0, 26: 0}

## 4. Minimal change surface
- `C11_LANDABLE` (line [357]) and `C11B_PIN_GAP` (line [361]) read ONLY
  `DISC_RECHECK.tsv` col0 + col7 (`_r[6]`); the C11b gap count is a single-column statistic.
- C7d fingerprints col5/col6 (lines [263]); C14 pins col2/col3/col4; no constant pins col7.
- Feasibility of a real self-description line (recheck_verify R1-R6): all 7 = True;
  the R129-obstacle group (3/4/22/27/28) = {3: True, 4: True, 22: True, 27: True, 28: True}.
- Verdict: **NO_SUFFICIENT_ALONE_DUE_TO_C18_PIN**. Flipping col7 to 有 + removing the 7 ids from
  `C11_LANDABLE`/`C11B_PIN_GAP` is NOT sufficient by itself because:
  (a) `C18_VACUOUS` pins c11_ok=0 / claims_you_rows=12 / claims_none_rows=19 / frozen_rows=12
      (measured gate values: (0, 0, 12, 19)); a real credential moves c11_ok and both claim counts,
      so C18 FAILs until deliberately re-pinned.
  (b) each product must acquire exactly one valid self-description line with `at` inside a
      ROUND_WINDOWS slot later than its establish round and `anchors=sha256(col4)`.
  (c) C12 requires frozen ids subset of claims-有; none of the 7 are frozen, so unaffected.
  (d) R128 rule currently forbids self-description lines on claims-none rows; after flipping,
      that branch is skipped and the new line becomes the credential.
- No time obstacle exists for these 7: they have no withdrawn credential and later windows
  exist (28 windows). The 5 ids 3/4/22/27/28 have a *different* obstacle: their previously
  withdrawn self-description lines carry at=17:39–17:40+08:00, outside all 28 windows
  (R129_RETRACTED.tsv), so replaying those exact lines can never verify.

## 5. C20 current state
- `realpath` literal lines: []; `inode` literal lines: [] -> C20 uses `os.path.normpath`
  only (source lines 1724/1859/1867). Symlink aliases are NOT normalised.
- `ra2youli/gamemd.exe` is a symlink (measured, see evidence) but is outside C20 scope.
- C20 resolved ledger symlink components: [].
- Effect of a symlink alias on C20's ledger path: conservative FAIL, not a silent pass.

## 6. C7 current state
- Three dead branches (exists / bytes= / none) are a LIVE C7b item, pinned at zero with a
  NOTE (C7_SHAPE_PIN, lines 288-289; NOTE at 321-325), NOT a historical-only description.
- Current gate exit=0, so the R137 "five FAIL" narrative is stale.

## Closeout
- Requested rounds (card): 80. Actual main-session tool rounds: ~16 including 1 evidence run.
  OVERTIME: NO. (re-tool authoritative count not available in this session.)
- Background processes: one early recon Bash task (id bdepx8akt) was moved to background by a
  120s tool timeout and was stopped precisely via TaskStop; no `kill`/`pkill -f` used.
  The evidence collector ran synchronously and spawned no background process.
  At closeout: no orphaned process from this card.
