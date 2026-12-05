# R323-S3-B summary

## Scope and discipline

Requested harness turns: 80.
Actual harness turns: 40 (manual count of assistant tool-call turns in this session; no harness turn counter was exposed).
OVERTIME: NONE (40 is within the requested 80).
gamemd.exe was not launched. No whole-text detail disassembly was used. The TSV was streamed once and PE reads were bounded.

## Final files

- /home/t628/projects/ra2-campaign-forge/_r323/s3/b/evidence.py
- /home/t628/projects/ra2-campaign-forge/_r323/s3/b/result.txt
- /home/t628/projects/ra2-campaign-forge/_r323/s3/b/SUMMARY_B.md

## B1 corpus and PE integrity

Corpus: _r281_lead/insn.tsv
sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (match)
Physical rows: 1392706
Parse failures: 0
CR lines: 0
Out-of-order address rows: 0

PE: ra2bench/gamemd.exe
sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (match)
Image base: 0x00400000

## B2 address 0x00410c70

Exact decoded row at 0x00410c70: none.
Nearest preceding decoded row: 0x410c6b, bytes 8b0d78e9a800, mov ecx, dword ptr [0xa8e978].
Nearest following decoded row: 0x410c71, bytes 3bc1, cmp eax, ecx.
Strict ret bounded body: cannot be established because 0x00410c70 is not a decoded instruction boundary.

## B3 direct calls into 0x00410c70

Whole-corpus direct call site count: 0.

## B4 retry body at 0x7d06e8

Exact decoded row: 0x7d06e8, bytes a1c882b700, mov eax, dword ptr [0xb782c8].
Strict ret bounded body: 0x007d06e8..0x007d06ff, 11 rows, complete.
Direct callers: 0x007c9461, 0x007d1063, 0x007d33df.
0x7c9461 is present as a direct caller: YES.

## B5 shared-caller separation

Rows:
0x7c94b3, bytes ff1578127e00, call dword ptr [0x7e1278].
0x7c9461, bytes e882720000, call 0x7d06e8.

Strict body containing 0x7c9461: 0x007c9442..0x007c946d, 16 rows.
Strict body containing 0x7c94b3: 0x007c946e..0x007c94bb, 30 rows.
Separator row: 0x7c946d, ret.
Common strict caller body: none.
Register or stack slot loads of either 0x00410c70 or 0x7d06e8 before either call: none. The 0x7d06e8 value appears as the direct call operand at 0x7c9461, not as a register or stack slot load.

## B6 PE anchors and controls

Slot 0x007e1278 raw32 dword0: 0x00410c70.
Indirect call bytes at 0x7c94b3: ff1578127e.
Direct retry call bytes at 0x7c9461: e8827200.
Retry body entry bytes at 0x7d06e8: a1c882b7.
First and last rows of the strict bodies at 0x7d06e8, 0x7c9461, 0x7c94b3, 0x7d1063 and 0x7d33df are recorded with RVA, file offset, bytes, bytes8 and dword0 in result.txt.
Positive controls: 4 of 4 PASS.
Fake address negative controls: 0x00410c6e has no TSV row, 0x00410c71 has a TSV row, 0xDEADBEEF is unmapped.

## B7 verdict

Verdict: H3.
Deciding rows: 0x410c6b and 0x410c71 bracket 0x00410c70, with no decoded row at 0x00410c70 itself. No direct call sites target 0x00410c70. The 0x7c9461 and 0x7c94b3 calls sit in separate strict ret bounded bodies split at 0x7c946d.

No runtime inference is made. 0x00410c70 is only the static PE raw32 value at slot 0x7e1278; this evidence does not claim that it equals a runtime target.
