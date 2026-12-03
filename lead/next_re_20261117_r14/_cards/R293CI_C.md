R293CI Card C: C16/C16b current FAIL forensics and C11 current-state confirmation

WORKDIR /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14. Read-only on invariant files. Never start gamemd.exe or any GUI. Request 80 turns. Deliver one complete recomputable result.

CONTEXT: the current check_disc.py run prints 2 FAIL, not 5: C16 sections hollowed out [(348,13706,13708),(350,12664,12676)] and C16b unpinned sections 13 > 2 with ids [416,417,418,419,420,421,422,423] (list truncated at 8). C11 currently reports ok=0 fail=0 frozen-unverifiable=12 claims-none=19, so the old "C11 5 FAIL" claim is stale.

QUESTION: establish a mechanically checkable account of the C16/C16b FAILs: which definitions/sections correspond to ids 348 and 350, what their pinned body sizes and current body sizes are, and whether the 13 unpinned sections are the R293 additions 2.416..2.428. Determine whether a natural real line exists for the two hollowed sections (C7-style) that would restore body size without fabricating evidence, and list the exact ids of all 13 unpinned sections.

METHOD: use one Python3 script writing _r293/r293ci/cardC/EVIDENCE_R293CI_C.md and summary.json. Work from the current invariant files and check_disc.py without editing them; copy to a sandbox under _r293/r293ci/cardC/tmp if you need to test mutations. Use one comprehensive script/batch to collect all evidence. Include positive and negative controls for each scanner.

CHECKS:
C1: parse check_disc.py for the C16_FLOORS table and list the entries for ids 348 and 350 with pinned body sizes; report current section headers and body sizes for those two ids in R14_COMMON.md and LEDGER; state which file each id belongs to.
C2: recompute the current body byte count for ids 348 and 350 and compare against pin and the 50-percent hollow threshold; show exactly how check_disc reaches FAIL.
C3: list all 13 unpinned section ids from the gate's own computation, not just the first 8; map each id to its section header and first line of content.
C4: for ids 348 and 350, search their current bodies for any line that appears to be a truncated or missing real line (e.g., a dangling bullet, an incomplete table row, a reference to evidence not present). Report candidate natural real lines if found; if none, say UNDETERMINED and list what evidence is missing.
C5: positive control: current gate output must contain both FAIL strings C16 and C16b; negative control: C11 FAIL count must be zero in the same output.
C6: run check_disc.py with a 90-second timeout and capture exit code and FAIL count; do not modify invariant files.

Report all sha256 values of the five invariant files and the check_disc.py source. Finish with a JSON block with keys gate_state, c16, c16b_ids, c11_current, controls_pass, sha256.
