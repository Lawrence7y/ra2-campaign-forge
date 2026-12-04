# R309 Independent Audit

Role: auditor, family hy4, model work/cn:hy4flash-free. Static only. No gamemd.exe launch.

## Deliverables and integrity

- audit.py: one-pass, streaming audit over the raw TSV corpus.
- audit_out.txt: single-run output of audit.py.
- Verified hashes: insn.tsv, gamemd.exe and symbols.json all match the card values.
- Corpus count: 1392706 TSV rows, 0 malformed rows.
- Hygiene: audit.py, audit_out.txt and this file use LF only, zero CR, zero backticks.

## Q1 answer

YES. The 48-entry array at 0x87c2a8 has four reserved slots in the strict walker body.

Predicate: the four loop sites 0x7cd99c, 0x7cd9a4, 0x7cd9ac and 0x7cd9b4 must each be a cmp esi,reserved-slot followed by je 0x7cd9c7; the loop body must contain call edi; the four post-loop sites 0x7cd9d2, 0x7cd9da, 0x7cd9e2 and 0x7cd9ea must each be push dword ptr [reserved-slot] followed by call edi; edi must be loaded at 0x7cd98b from dword ptr [0x7e11e4] and not redefined before pop edi; the reserved-index sets must be equal.

Result: excluded indices are [1, 9, 13, 17] for addresses 0x87c2ac, 0x87c2cc, 0x87c2dc and 0x87c2ec. Post-loop push indices are also [1, 9, 13, 17]. set_equal=True, callee_ok=True, loop_cmp_je_ok=True, post_push_call_ok=True, body_call_edi=True, edi_redefs_between_load_and_pop=[]. Q1_PREDICATE=True.

A separate boundary operand at 0x7cd9ca cmp esi,0x87c368 is the exclusive end of the 48-dword range and is not counted as an entry reference.

## Q2 answer

YES. The lazy-init helper 0x7cd9f5 through 0x7cda53 is the only strict-body writer, and array-value readers are limited to the four named functions.

Writer predicate: mnemonic mov with a dword ptr memory destination whose address expression is an array entry, a scaled base 0x87c2a8 expression, or esi inside the walker/helper strict-body window. Reader predicate: mov, push or cmp that loads a dword value from the same array addresses; lea is excluded because it only materializes an address.

Result: the sole writer row is 007cda38 893e mov dword ptr [esi], edi with function start 0x7cd9f5. Reader functions are exactly [0x7cd960, 0x7cd989, 0x7cd9f5, 0x7cda56]. The 0x7cda56 body is the immediately following strict function, not part of 0x7cd9f5..0x7cda53. Q2_PREDICATE=True.

## Controls

- Positive: array operand at 0x7cd9fc found; indirect slot 0x7e11e4 found; writer at 0x7cda38 found; reader at 0x7cda5c found.
- Negative: bogus array address 0x87c2a7 not found; bogus indirect slot 0x7e1100 not found; no writer outside the helper; no reader outside the four named function starts.
- PE anchors: MZ, e_lfanew, PE signature, image_base and .text section were parsed from bounded header reads; all 11 key instruction byte encodings match between PE file bytes and TSV bytes. ALL_PE_ANCHORS_OK=True.
- Result hygiene from audit_out.txt: CR_COUNT=0, BACKTICK_COUNT=0.

## Comparison with executor summaries

Q1 AGREEMENT: SUMMARY_A.md reports H1 and the same reserved-index set with matching post-loop pushes and the same 0x7e11e4 callee.

Q2 AGREEMENT: SUMMARY_B.md is absent from _r309/cardB, but cardB/result.txt reports VERDICT=H1, STRICT_BODY_ARRAY_STORES with only 007cda38, and EXTRA_READERS=none, matching this audit.

Actual turn count: 34.
