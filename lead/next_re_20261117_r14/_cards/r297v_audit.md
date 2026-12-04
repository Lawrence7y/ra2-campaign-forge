# R297V Cross-family audit: tail reachability and slot0 template

Round R297V read-only cross-family audit. Do not execute any change to files outside _r297v/audit. Do not launch gamemd.exe. Do not use whole-text Capstone detail disassembly.

Audit the two executor deliverables in lead/next_re_20261117_r14/_r297v/cardA and lead/next_re_20261117_r14/_r297v/cardB. Their evidence.py, result.txt and SUMMARY files must exist. Independently recompute every numeric claim using the same inputs with your own short script. Write one AUDIT.md in _r297v/audit with numbered checks C1 through C10 and PASS/FAIL per check. One command run, no iterative probing.

Checks:
C1 input hashes match the values stated in the summary for insn.tsv and gamemd.exe.
C2 every branch row with source in 0x49db00..0x49e3a9 and target in 0x49db6a..0x49e3a9 is listed and matches an independent TSV scan.
C3 there is no frame setup push ebp or mov ebp esp inside 0x49db6a..0x49e3a9 that creates a new frame distinct from 0x49db08.
C4 all ret rows in the range are enumerated and each esp restore is verified.
C5 PE bytes at each reported branch source and target match the reported bytes.
C6 positive control jne 0x49db2a bytes 753e and negative controls 0x49db69 and 0x49db6b are non-vacuous. If any control is vacuous, fail the check explicitly.
C7 all four slot0 slices have the stated row counts and end at the stated ret.
C8 the four canonical normalized instruction sequences and the pairwise equality labels are correct.
C9 the raw-byte masked comparison labels and significant-event order claims are correct.
C10 executor verdicts are calibrated: no constructor or destructor identity claim and no runtime execution-order claim.

Use at most 50 turns and finish in a single delivery. Requested budget 8 minutes.
