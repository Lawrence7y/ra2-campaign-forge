# R323-S3-AUD Cross-Family Static Audit

## Scope and budget
- Requested turns: 80
- Actual harness turns: 22 batched tool calls (one script write, several patch-and-rerun cycles, all recomputations batched into single commands). OVERTIME: none.
- Static only: no gamemd.exe launch, no whole-text detail disassembly, one TSV streaming pass per evidence run, bounded PE section reads.
- Independent recomputation method: a single binary streaming pass collects SHA-256, physical row count, parse failures, CR count, exact decoded rows for a fixed watch set, nearest-ret boundaries from two monotone address arrays, a whole-corpus direct-call census keyed by mnemonic plus exact operand, and bounded PE section-mapped raw32 reads via pefile. Executor verdicts were not used as inputs.

## Artifacts
- Script: _r323/s3/audit/evidence.py
- Full evidence: _r323/s3/audit/result.txt (229 lines, zero CR bytes, zero backticks)

## Verdicts

### V1 corpus sha256, physical row count, parse failures, PE sha256: AGREE
Recomputed corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, physical rows 1392706, parse failures 0, CR bytes 0; PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000. Both A and B report the same values.

### V2 exact row and five neighbours at 0x7d13bf: DISAGREE
The exact row agrees: 7d13bf e834000000 call 0x7d13f8. The following five rows in A (7d13c4, 7d13c5, 7d13cb, 7d13cf, 7d13d1) agree with the recomputation. The preceding five rows in A result.txt are 7d13ad, 7d13ae, 7d13b4, 7d13ba, 7d13bc; the correct immediately preceding five decoded rows are 7d13ae, 7d13b4, 7d13ba, 7d13bc, 7d13be. A dropped the immediate predecessor 7d13be push esi and substituted one older row, because its code takes indices -6:-1 of the captured ring instead of the five immediately preceding rows. A SUMMARY_A.md text does state the correct immediate predecessor at 7d13be, so the defect is confined to the result.txt neighbour block. B did not audit this address (UNSUPPORTED for B).

### V3 strict ret bounded owner body of 0x7d13bf: DISAGREE
Nearest preceding ret 0x7d1385 and following ret 0x7d13d5 agree with A. The strict body is the decoded rows between those ret boundaries: first 7d1386 push esi, last 7d13d5 ret, row count 29 (at most 120, full rows emitted in the audit evidence). A reports first_row=7d13bf, row_count=9, and only the 9 rows from 7d13bf to 7d13d5, i.e. it started the body at the call site instead of at the first decoded row after the preceding ret. The 20 rows 7d1386 through 7d13bc were omitted by A. B did not audit this address (UNSUPPORTED for B).

### V4 exact row at 0x7d13f8 and strict helper body with field 0x50 store: AGREE
Recomputed exact rows: 7d13f8 8b442404 mov eax, dword ptr [esp + 4]; 7d13fc c7405020cb8700 mov dword ptr [eax + 0x50], 0x87cb20; 7d1403 c7401401000000 mov dword ptr [eax + 0x14], 1; 7d140a c3 ret. Strict ret bounded helper body is 7d13f8 through 7d140a, four decoded rows (four rows including the ret), bounded by rets 0x7d13f7 and 0x7d140a. A's excluded_helper_vptr_row exactly matches 7d13fc and A correctly places it inside helper 0x7d13f8-0x7d140a and outside the 7d13bf body. A did not enumerate the three-row helper body in its own result, but every statement it made about V4 agrees. B did not audit this address (UNSUPPORTED for B).

### V5 whole-corpus direct call census into 0x7d13f8 and 0x7d13bf: AGREE
Recomputed: two direct call rows into 0x7d13f8, at 7d13bf (e834000000 call 0x7d13f8) and 7d144a (e8a9ffffff call 0x7d13f8); zero direct call rows into 0x7d13bf. A reports positive_helper_calls_total=2 and zero direct call sites into 0x7d13bf, which agree. A did not print the two caller addresses as a census list, but its counts and the positive control label for 0x7d144a are consistent with the recomputation. B did not audit these addresses (UNSUPPORTED for B).

### V6 strict body of 0x7d13bf content counts: DISAGREE
Within the correct strict body 7d1386..7d13d5 (29 rows), recomputed: field 0x50 references 0; vptr-like immediate writes 0; argument/state setup rows before the helper call 8 (including 7d13be push esi as the direct argument and 7d13a0 e8cf1f0000 call 0x7d3374 followed by 7d13a5 mov esi,eax as the argument-base origin); direct call rows 3 with targets 0x7cd960, 0x7d3374, 0x7d13f8; indirect call rows 3 ([0x7e1330], [0x7e12ac], [0x7e11d0]); direct calls into known owners 0. A agrees on field 0x50 = 0, vptr = 0 and known-owner calls = 0, but reports argument setup rows = 0, direct call rows = 2, direct targets = 1 and indirect calls = 1, and places 7d13be push esi and the 0x7d3374 call outside the body. Those disagreements all follow from the truncated body in V3. B did not audit this address (UNSUPPORTED for B).

### V7 exact row and ten neighbours at 0x00410c70, strict body existence: AGREE
Recomputed: no decoded row at 0x00410c70; it lies between 0x410c6b mov ecx, dword ptr [0xa8e978] and 0x410c71 cmp eax, ecx. The preceding ten and following ten rows match B's lists exactly. No strict ret bounded body exists because the address does not decode. B reports exact_row=none and strict_ret_bounded_body=none, agreeing. A did not audit this address (UNSUPPORTED for A).

### V8 direct call census into 0x00410c70 and 0x7d06e8, 0x7c9461 presence: AGREE
Recomputed: zero direct calls into 0x00410c70; three direct calls into 0x7d06e8, at 7c9461 (e882720000 call 0x7d06e8), 7d1063 (e880f6ffff call 0x7d06e8) and 7d33df (e804d3ffff call 0x7d06e8). 0x7c9461 is present. B reports the same three caller addresses and call_0x7c9461_present=YES, agreeing. A did not audit these addresses (UNSUPPORTED for A).

### V9 strict bodies containing 0x7c94b3 and 0x7c9461, slot-value loads: AGREE
Recomputed rows: 7c94b3 ff1578127e00 call dword ptr [0x7e1278]; 7c9461 e882720000 call 0x7d06e8. They are not in one strict body: 7c9461 sits in 7c9442..7c946d (16 rows), 7c94b3 sits in 7c946e..7c94bb (30 rows), separated by the ret at 7c946d. No load of 0x00410c70 or 0x7d06e8 into a register or stack slot occurs before either call inside its own strict body; 0x7d06e8 appears only as the direct call operand at 7c9461. B reports exactly these bodies, the separator row, common_strict_ret_bounded_body=none and all four load checks as none, agreeing. A did not audit these addresses (UNSUPPORTED for A).

### V10 PE raw32 anchors: AGREE
Recomputed section-mapped raw32: 0x7e1278 = 700c4100 (dword 0x00410c70); 0x00410c70 = 003bc17d; 0x7c94b3 = ff157812; 0x7c9461 = e8827200; 0x7d06e8 = a1c882b7; 0x7d13bf = e8340000; 0x7d13fc = c7405020. Strict body boundaries recomputed: 7d1385 and 7d13d5 for the 7d13bf body, 7d13f7 and 7d140a for the helper, 7c9442 and 7c946d, 7c946e and 7c94bb, 7d06e8 and 7d06ff. Every anchor byte string and dword reported by A and B agrees with the recomputation. Caveat: three of B's byte positive controls self-report FAIL because B compares a 4-byte raw32 read against a 5-byte expected string; this is a control-design length mismatch, not a disagreement in the anchor bytes.

### V11 executor verdicts against exact rows: AGREE
Executor A verdict is H2. Under the recomputed strict body, field 0x50 references 0, vptr-like immediate writes 0, and direct calls into known owners 0; the field 0x50 store is in the separate helper body 0x7d13f8-0x7d140a. H2 is consistent with the exact rows even though A's reported body rows were truncated. Executor B verdict is H3. The address 0x00410c70 has no decoded row and no strict body, so H3 is consistent with the exact rows. No runtime or object-identity claim is made.

### V12 file hygiene: DISAGREE
Recomputed byte counts: _r323/s3/a/result.txt 127 lines, zero CR, zero backticks; _r323/s3/a/SUMMARY_A.md 28 lines, zero CR, zero backticks; _r323/s3/b/result.txt 240 lines, zero CR, zero backticks. _r323/s3/b/SUMMARY_B.md does not exist in _r323/s3/b/ at audit time, although B's evidence.py was still being written when the audit started. A declares requested turns 80, actual harness turns 5, OVERTIME none. B has no summary deliverable and therefore declares neither requested turns nor actual turns nor OVERTIME in its outputs. The three existing files satisfy the zero-CR and zero-backtick requirement; the missing fourth file and missing turn declarations make V12 a DISAGREE.

## Summary
- AGREE: V1, V4, V5, V7, V8, V9, V10, V11
- DISAGREE: V2, V3, V6, V12
- Material finding: executor A truncated the strict ret bounded body of 0x7d13bf at the call site, reporting 9 rows from 7d13bf instead of the 29 decoded rows from 7d1386 to 7d13d5. This shifts reported argument setup, direct-call targets and indirect-call counts, but does not change the deciding zero counts for field 0x50, vptr stores and direct calls into known owners, so A's H2 verdict survives.
- Material finding: executor B did not deliver SUMMARY_B.md, so requested turns 80, actual turns and OVERTIME are not stated in B's outputs.
- All statements here are about decoded rows and static PE bytes only. No runtime claim and no object identity claim beyond decoded rows.
