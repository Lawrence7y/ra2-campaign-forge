# R323B Lead Gate Present-State Recompute

## Question and discriminator
Question: are ids 3, 4, 22, 27, 28 still the five C11 never-FAIL gap ids, and what is the present mechanism that prevents them from ever failing?
Discriminator: exact C11_LANDABLE/C11B_PIN_GAP constants in the canonical checker plus the present col7 values of all 12 landable ids in DISC_RECHECK.tsv.

## Measured evidence
- Canonical script: lead/next_re_20261117_r14/check_disc.py. sha256 5bec8916326bc873dec3afdbec02ccc769294ba1585a137691964ca8ff62e153. 1570 lines.
- C11 begins at line 353. Line 357 is C11_LANDABLE = {3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28}. Line 361 is C11B_PIN_GAP with the same 12 ids.
- Lines 363-372 recompute the gap by selecting landable rows whose col7 does not start with the Chinese character for has; it then FAILs only if that gap drifts from the pinned list. This does not make any of the 12 rows fail for missing recheck; the gap itself is frozen.
- Canonical table lead/next_re_20261117_r14/DISC_RECHECK.tsv has 32 rows, all width 7. The 12 landable ids all have col7 starting with the Chinese character for none:
  - 3, 4, 22, 27, 28: none with the R129 retraction note stating the self-report line could not be temporally valid and the claim was withdrawn.
  - 11, 12, 13, 14, 15, 17, 26: none with the note that only the enactment round carries it.
- Therefore the R137 phrase five FAIL is stale as a description of an active checker outcome: in the present script, those five rows are included in the pinned gap and do not generate the old five FAIL. The five remain historically significant because they are the five withdrawn self-report rows, not because the current checker fails them.

## Controls and conclusion
- Positive control: the number of landable ids is 12 from both the set literal and the PIN list; the number of present gap rows is 12 from DISC_RECHECK.tsv.
- Negative control: no landable row has col7 starting with has, so the C11 branch that requires a recheck self-description is not triggered by any of these rows.
- Conclusion: H1 for present-state provenance. The 12 never-FAIL ids are declared in C11_LANDABLE and pinned in C11B_PIN_GAP; all 12 currently claim none in col7. The special five are the R129-retracted ids 3, 4, 22, 27, 28. Any fix that changes them to has without a valid self-description would make C11 fail them, so a real fix must change both data rows and the deliberate pin.
- Current-version blind spot, C20 realpath/inode, and C7 three natural true lines remain under the delegated gate card; no claim is made here beyond the C11 present state.
