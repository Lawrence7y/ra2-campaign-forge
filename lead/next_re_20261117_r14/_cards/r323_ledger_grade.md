TASK R323-D: FACT_INDEX F24/F29/F23/F35 PRESENT EVIDENCE AUDIT
Repo: /home/t628/projects/ra2-campaign-forge. Work from FACT_INDEX.tsv, the _r* evidence directories, coverage.tsv and function_atlas.tsv. Do not modify any file. Do not estimate numbers.
Question: for F24 and F29, locate the current body text and the primary evidence files, quote the precise numeric and address claims, and identify any cross-family discrepancy in what the body asserts versus what the evidence file contains. For F23 and F35, report the current grade field values, which evidence files are readable (coverage.tsv or function_atlas.tsv), and which numbers can and cannot be recomputed. If coverage.tsv/function_atlas.tsv are unreadable, state that the F23 five numbers and F35 denominator cannot be backfilled. Check whether the historical 86.19 percent value is recomputable from present inputs.
Batch all evidence into one command: rg anchors, line numbers, sha256 of FACT_INDEX.tsv and any evidence files read, counts, and a compact conclusion. No edits. No gamemd launch.


DISPATCH RULES
- Request 80 turns. Use ONE batched bash command for all evidence. Do not split into one-fact-per-command probes.
- Use pefile/capstone disasm_lite for any full-section scan; never open md.detail=True over the whole 4MB text at once. Only targeted addresses may use detail=True.
- Output every number as measured, with the exact command output included. No estimates. Mark positive and negative controls.
- Do not launch gamemd.exe or do any dynamic work. Do not modify R14_COMMON, LEAD_LOCK, LEDGER, STATUS_BOARD, BOARD_ARCHIVE, or any CR invariant file. Do not write _cards.
- Report raw addresses, byte sequences, file offsets, xrefs, table slots and a compact conclusion. Distinguish proved from hypothesized.
