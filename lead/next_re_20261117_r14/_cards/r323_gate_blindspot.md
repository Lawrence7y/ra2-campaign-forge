TASK R323-C: GATE CURRENT-VERSION BLIND SPOT AND C20/C7/C11 PRESENT STATE
Repo: /home/t628/projects/ra2-campaign-forge. Work only from check_disc.py, existing checker scripts, and current files. Do not modify any file.
Question 1: design a mechanical criterion for 'which file is the current version' that remains correct when a version upgrade writes the new versioned directory BEFORE updating any pointer in a manifest. Inspect how check_disc.py currently resolves versions, and produce exact file/line anchors plus a proposed check that flags inconsistency without guessing.
Question 2: measure the present state of C11 checks for ids 3,4,22,27,28 (R137 said 5 FAIL, verify whether still true), and enumerate all twelve never-FAIL ids with file/line anchors and what each actually asserts. Question 3: for C7 dead branches and C20 realpath/inode consistency, report exact current code anchors and whether they can pass on present files.
Batch all evidence into one command: grep/rg anchors extracted, counts, sha256 of relevant scripts, and a compact conclusion. Include positive and negative controls. No dynamic execution of gamemd.exe. No edits.


DISPATCH RULES
- Request 80 turns. Use ONE batched bash command for all evidence. Do not split into one-fact-per-command probes.
- Use pefile/capstone disasm_lite for any full-section scan; never open md.detail=True over the whole 4MB text at once. Only targeted addresses may use detail=True.
- Output every number as measured, with the exact command output included. No estimates. Mark positive and negative controls.
- Do not launch gamemd.exe or do any dynamic work. Do not modify R14_COMMON, LEAD_LOCK, LEDGER, STATUS_BOARD, BOARD_ARCHIVE, or any CR invariant file. Do not write _cards.
- Report raw addresses, byte sequences, file offsets, xrefs, table slots and a compact conclusion. Distinguish proved from hypothesized.
