R297AM INDEPENDENT AUDIT SUMMARY

Role: auditor, family=hy4, provider=magpie-anthropic, model=work/cn:hy4flash-free
Card: /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/R297AM-AUD.md
Artifacts: _r297am/audit/evidence.py, _r297am/audit/result.txt, _r297am/audit/SUMMARY_AUD.md
Gamemd.exe was NOT launched. No whole-.text detail disassembly. No gate files, FACT_INDEX, CR invariants, four-piece files or executor outputs were edited.

Method: one Python script streams the same TSV once and seeks the same PE with bounded reads. All numbers below were recomputed independently from source bytes, not adopted from lead or executor labels.

PER-ASSERTION VERDICTS

ASSERTION 1: PASS
  TSV sha256 actual equals claim 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e.
  PE sha256 actual equals claim 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
  TSV rows 1392706; PE image_base 0x400000, 5 sections.

ASSERTION 2: PASS
  Global 0xb0cc1c has exactly 6 operand-token rows: 1 write at 0x6d0081 and 5 reads at 0x6d0782, 0x6d10ac, 0x6d143a, 0x6d177b, 0x6d17b8.
  Per-read-body token counts (0xb0cb78, 0xb0c1c0, 0x6d1770, 0x6d0a20):
    0x6d0782: 1, 1, 0, 0
    0x6d10ac: 2, 2, 0, 0
    0x6d143a: 1, 1, 0, 0
    0x6d177b: 1, 1, 0, 0
    0x6d17b8: 1, 1, 0, 0
  Every read body contains at least one 0xb0cb78 and one 0xb0c1c0 token. Verified by streaming TSV only.

ASSERTION 3: FAIL
  All five claimed read-body starts are real decoded TSV rows (0x6d0680, 0x6d0fd0, 0x6d1200, 0x6d1770, 0x6d17b1), each immediately after a ret and four alignment nops in the actual instruction stream.
  Exact decoded E8/E9 in-edges per claimed start:
    0x6d0680: E8=1 (src 0x6922f4, bytes e887e30300), E9=0
    0x6d0fd0: E8=1 (src 0x6d03cc, bytes e8ff0b0000), E9=0
    0x6d1200: E8=3 (src 0x6d0525, 0x6d094d, 0x6d1640), E9=0
    0x6d1770: E8=0, E9=0
    0x6d17b1: E8=0, E9=0
  Claim that E8 sources into 0x6d0fd0 are exactly one at 0x6d3a3e is FALSE: the one E8 source is 0x6d03cc. Row 0x6d3a3e is bytes e8dd5e0000 and decodes to 0x6d9920, not 0x6d0fd0.
  Claim that E8 and E9 sources into 0x6d1770, 0x6d17b1 and the other three body starts are zero is FALSE for 0x6d0680 (1 E8) and 0x6d1200 (3 E8). It is TRUE for 0x6d1770 and 0x6d17b1.
  Exact differing numbers: claimed E8 into 0x6d0fd0 source 0x6d3a3e, actual 0x6d03cc; claimed zero E8 into 0x6d0680 and 0x6d1200, actual 1 and 3.

ASSERTION 4: PASS
  Raw dword 0x6d1770 has exactly 3 PE hits: 0x7e195c, 0x7edfac, 0x7f108c (all in .rdata).
  Raw dword 0x6d0a20 has exactly 3 PE hits: 0x7e19a4, 0x7edff4, 0x7f10d4 (all in .rdata).
  TSV token count for both 0x6d1770 and 0x6d0a20 is 0. These slots are PE-only evidence, not TSV tokens.

ASSERTION 5: FAIL
  All seven immediate stores exist at the claimed addresses with the claimed values and C7 /0 immediate forms:
    0x7e195c: 0x40d1bc (absolute 0x884d00), 0x40d29b (ebx+0x5518), 0x5bda68 (esi+0x5518), 0x5be0b4 (ebp+0x5518)
    0x7edfac: 0x5be9cd (esi+0x5518), 0x6cfe6e (edi+0, i.e. zero offset through edi with edi = esi+0x5518)
    0x7f108c: 0x6922cb (esi+0x5518)
  Their seven ret-bounded body starts are distinct (0x40d1a6, 0x40d287, 0x5bda35, 0x5bdf68, 0x5be9a7, 0x6cfe1a, 0x692285) and form three disjoint families by value. All seven body starts have zero exact decoded E8 and E9 in-edges.
  However, the claim "All use a 0x5518 object offset except 0x6cfe6e" is FALSE: 0x40d1bc stores to absolute address 0x884d00, not to a 0x5518 object offset. Exact differing detail: 0x40d1bc base=absolute disp=0x884d00, expected 0x5518 offset.

ASSERTION 6: FAIL
  Fake targets 0x6d1771 and 0x6d0a21 have zero exact decoded E8 and E9 in-edges (PASS for that subclaim).
  PE byte anchors disagree with two claimed strings:
    0x6d177b actual a11cccb000, claimed a28bccb000 -> MISMATCH
    0x6d17b8 actual 8b0d1cccb000, claimed 8b0dbccb000 -> MISMATCH (the claim string has 11 nibbles and cannot be a 5-byte literal)
    0x6d0782 actual 8b0d1cccb000, claimed 8b0d1cccb000 -> MATCH
    0x6d0081 actual a31cccb000, claimed a31cccb000 -> MATCH
  Exact differing bytes: a11cccb000 versus a28bccb000 at 0x6d177b; 8b0d1cccb000 versus 8b0dbccb000 at 0x6d17b8.

ASSERTION 7: FAIL
  Both executor verdicts are H2, which is directionally consistent with multiple vtable families and with the absence of a decoded path from the read bodies into the dispatch pair. But the independent stream contradicts three lead precheck labels: the 0x6d0fd0 E8 source, the zero in-edges at 0x6d0680/0x6d1200, and the two PE byte anchors. Per the audit rule, these are marked FAIL with exact differing numbers rather than silently adopted. The executor cardA already printed the two anchor strings as MISMATCH and reported the absolute form at 0x40d1bc; it still reached H2. The H2 outcome itself is not refuted by new evidence, but the task's numbered assertions are not all satisfied.

FINAL VERDICT: REFUTED

Basis: assertions 3, 5 and 6 fail on independently recomputed data. A1, A2 and A4 pass. Assertion 7 fails because lead precheck labels are contradicted by the stream.

CONTROLS
  fake token 0xb0cc1d count 0
  fake token 0x7e195d count 0
  fake token 0x7edfad count 0
  fake token 0x7f108d count 0
  fake target 0x6d1771 decoded E8=0 E9=0
  fake target 0x6d0a21 decoded E8=0 E9=0
  decoded branch rows 71538
  ret rows 31082
  result.txt CR count 0, backtick count 0, LF only
  evidence.py CR count 0, backtick count 0, LF only
  SUMMARY_AUD.md CR count 0, backtick count 0, LF only

REPRODUCTION
  cd /home/t628/projects/ra2-campaign-forge
  python3 _r297am/audit/evidence.py
  The script performs one streaming TSV pass plus bounded PE seeks and rewrites result.txt deterministically.

TURN COUNT
  Requested budget 80 turns. Actual tool rounds used: 13. Delivered as soon as the reproducible verdict existed.
