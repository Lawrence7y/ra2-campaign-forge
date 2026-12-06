# R485 Card C · C11 twelve never-FAIL id current-state verification (80 rounds)
Secondary gate task. Question: the R137 description of "5 FAIL" for C11 ids 3,4,22,27,28 may be outdated. What is the current on-disk truth: which check_disc.py-derived result rows for the twelve C11 ids actually show FAIL, which are frozen/pass-through, and what is the exact mechanism that makes an id never fail? The discriminating observation is the current check result file plus the source branch structure: if no result row can ever be FAIL for an id, that is a frozen id, not a passing check.

Environment: t628 static-only, no gamemd.exe. Work inside repository. Files likely relevant: check_disc.py, DISC_RECHECK artifacts, R17 ledger records. Do not modify any file outside _r485/cardC.

Deliverable: write /home/t628/projects/ra2-campaign-forge/_r485/cardC/forensic.py, evidence.json, summary.md. One consolidated Python run emits all evidence plus positive and negative controls; no one-off probes. Script rerunnable and self-checking. No backticks in summary.md. All numbers measured.

Required evidence:
1. Locate the current check_disc.py result artifact(s) and the twelve C11 id definitions. For each id 1..12, report the on-disk result status (PASS/FAIL/SKIP/absent) with file path and exact line or JSON key. Report how many are currently FAIL, and explicitly whether ids 3,4,22,27,28 are all FAIL now.
2. Trace in check_disc.py source (read-only) the decision branches that can produce FAIL for each of the twelve ids. Mark ids that have no reachable FAIL branch as frozen/never-FAIL, and name the branch or constant that freezes them. Report line numbers.
3. For at least two ids that do have FAIL branches, report the exact condition and a positive control from historical results where FAIL was emitted; if no historical FAIL exists, state so.
4. Controls: positive control = a check id with a reachable FAIL branch and at least one non-PASS result in available artifacts; negative control = a randomly chosen id not in C11 whose result set is also all-PASS, reported with path. Both must be measured by your script.
5. Final verdict: update the status of the five R137 ids from current evidence; distinguish "currently FAIL" from "never FAIL by construction". If the current artifacts do not contain runnable result rows for all twelve ids, state that explicitly and list what is missing; do not guess.

Do not touch any file outside _r485/cardC. No source of harness/server.py, re_guardian.py, re-tool, COMPACT_STATE slots, or st_mtime_ns.
