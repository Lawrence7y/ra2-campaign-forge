R297AR AUDIT CARD

Role auditor. Request 40 turns. Read-only static audit. Never launch gamemd.exe. Do not trust executor prose on authority; recompute numbers yourself from _r281_lead/insn.tsv, ra2bench/gamemd.exe and out/reverse/symbols.json.

Audit these claims from R297AR and report PASS or FAIL with your own recomputed numbers for each:
1. _r281_lead/insn.tsv has 1392706 rows and sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e.
2. ra2bench/gamemd.exe sha256 is 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 and ImageBase is 0x400000.
3. The E8 at 0x40d19f resolves to 0x7c978a, and the E8 at 0x40d195 resolves to 0x5bda40.
4. 0x7c978a has 336 decoded E8 in-edges in the corpus, and 0x40d19f is one of them.
5. The 0x7c978a strict body has no immediate stores of 0x7e195c, 0x7edfac or 0x7f108c and no write at offset 0x5518.
6. Address 0x87f7e8 lies in the .data virtual span but past the .data raw-backed end 0x87e000, so its load-time bytes are zero-fill.
7. The corpus has 3698 rows containing token 87f7e8, of which 3691 are exactly mov ecx, 0x87f7e8.
8. There is exactly one absolute write to [0x87f7e8] at 0x40d1b2 with value 0x7e1964, and 0x7e1964 is the MouseClass vtable_va in symbols.json.
9. There are zero small-offset writes to 0x87f7e8, but there are at least two dereference reads of [0x87f7e8] into edx.
10. The fake address 0x87f7e9 has zero exact dword hits in the raw image.

Write your script to _r297ar/audit/audit_r297ar.py and output _r297ar/audit/audit_out.txt. Use a single streaming TSV pass and bounded PE reads. All files LF with zero CR bytes and zero backtick characters. Finish with a line AUDIT_TOTAL n PASS p FAIL f. Your prose will not be adopted on authority; the lead session will recompute independently.
