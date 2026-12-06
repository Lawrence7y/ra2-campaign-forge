R297AM CARD A SUMMARY

Role: executor family=hy4 provider=magpie-anthropic model=work/cn:hy4flash-free
Card: /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/R297AM-A.md
Artifacts: _r297am/cardA/evidence.py, _r297am/cardA/result.txt, _r297am/cardA/SUMMARY_A.md
Gamemd.exe was NOT launched. No whole-.text detail disassembly. No gate files, FACT_INDEX, CR invariants or the four pieces were edited.

VERDICT: H2

Question: do all five read sites of global 0xb0cc1c feed the 0x6d1770 and 0x6d17b1 dispatch pair through the 0xb0cb78 index table and the 0xb0c1c0 plus index times 0x60 structure table?
H1 requires all three of: (a) every read body references both tables, (b) each read body has an exact decoded E8 or E9 in-edge path terminating at a dispatch body, (c) the only decoded in-edges into the dispatch bodies come from their own paired bodies.
Emitted result: (a)=True, (b)=False, (c)=False. Any one failure selects H2; two failed.

DECISION INPUTS (from result.txt only)

All 0xb0cc1c operand-token rows: 6 total, 5 reads and 1 write.
Sites and ret-bounded bodies:
  0x6d0081 write a31cccb000 body 0x6d0081..0x6d024d rows 175 bytes 461
  0x6d0782 read  8b0d1cccb000 body 0x6d0782..0x6d09b3 rows 156 bytes 564
  0x6d10ac read  8b151cccb000 body 0x6d10ac..0x6d1128 rows  42 bytes 125
  0x6d143a read  8b151cccb000 body 0x6d143a..0x6d14ef rows  43 bytes 182
  0x6d177b read  a11cccb000 body 0x6d177b..0x6d17ae rows  17 bytes  54
  0x6d17b8 read  8b0d1cccb000 body 0x6d17b8..0x6d17ec rows  17 bytes  55

Token counts per read body (0xb0cb78, 0xb0c1c0, 0x6d1770, 0x6d0a20):
  0x6d0782: 1, 1, 0, 0
  0x6d10ac: 2, 2, 0, 0
  0x6d143a: 1, 1, 0, 0
  0x6d177b: 1, 1, 0, 0
  0x6d17b8: 1, 1, 0, 0
So (a) holds. Every read body does reference both tables, but none references either dispatch body by token.

Decoded E8/E9 in-edges (exact rel32 arithmetic from instruction end, not token matching):
  0x6d1770 decoded E8/E9 in-edges 0, operand-token hits 0
  0x6d17b1 decoded E8/E9 in-edges 0, operand-token hits 1 (row 0x6d1779, bytes 7536, jne 0x6d17b1, short rel8, not E8/E9)
  0x6d0a20 decoded E8/E9 in-edges 0, operand-token hits 0
  each read start 0x6d0782, 0x6d10ac, 0x6d143a, 0x6d177b, 0x6d17b8: decoded E8/E9 in-edges 0
  decoded E8/E9 in-edges into both dispatch bodies total 0
So (b) fails: no read body has a decoded E8 or E9 edge terminating at either dispatch body. Read bodies use direct calls into helper code (for example 0x6cfd40, 0x6d09c0, 0x6d1200, 0x6d04d0) and indirect calls such as call dword ptr [edx+0x34], never an E8/E9 into 0x6d1770 or 0x6d17b1.
So (c) fails: the two dispatch bodies are entered by fall-through from 0x6d1770 and the short conditional jump 7536 at 0x6d1779; there are zero decoded E8/E9 in-edges at all. The only token endpoint at 0x6d17b1 is a rel8 jne, which the method explicitly excludes. The 0x6d0782 start is reached by short jne 750a at 0x6d0776, likewise not an E8/E9 edge. These are the token-versus-decoded discrepancies recorded in result.txt section 3.

The paired bodies 0x6d177b and 0x6d17b8 themselves are read sites: they use the same 0xb0cb78 index and 0xb0c1c0 + index times 0x60 formula, then call 0x723ea0 or 0x723eb0 respectively, and return. They are not reached by decoded E8/E9 edges from the other three read bodies. The dispatch pair is a self-contained 0x11c7 and 0x11c8 message-id check inside one function, not a destination of an E8/E9 call graph from the read sites.

PE BYTE ANCHORS (raw file bytes, section .text, RVA = VA minus 0x400000)
  0x6d177b file offset 0x2d177b raw8 a11cccb0008b0485, card expectation a28bccb000 -> MISMATCH
  0x6d17b8 file offset 0x2d17b8 raw8 8b0d1cccb0008b04, card expectation 8b0dbccb000 -> MISMATCH
  0x6d0782 file offset 0x2d0782 raw8 8b0d1cccb0003bc1, card expectation 8b0d1cccb000 -> MATCH
  0x6d0081 file offset 0x2d0081 raw8 a31cccb00033edbf, card expectation a31cccb000 -> MATCH
The two mismatches are card-side expectation typos, not corpus or PE anomalies. The on-disk bytes a11cccb000 and 8b0d1cccb000 match the TSV rows at 0x6d177b and 0x6d17b8 exactly. The card strings a28bccb000 and 8b0dbccb000 are respectively a wrong opcode/digit and an odd-length hex string (11 nibbles), so they cannot be literal 5-byte sequences. Both raw values and expected values are printed verbatim in result.txt; the verdict does not depend on these two strings.

RAW DWORD HITS AND TABLE SLOTS
  0x6d1770 raw dword hits 3: VAs 0x7e195c, 0x7edfac, 0x7f108c
  0x6d0a20 raw dword hits 3: VAs 0x7e19a4, 0x7edff4, 0x7f10d4
  table 0x7e195c dword0 0x6d1770 dword1 0x7fab38, slot48 0x7e19a4 = 0x6d0a20
  table 0x7edfac dword0 0x6d1770 dword1 0x805ea0, slot48 0x7edff4 = 0x6d0a20
  table 0x7f108c dword0 0x6d1770 dword1 0x809060, slot48 0x7f10d4 = 0x6d0a20
All three table addresses and their +0x48 slots verify. This is a .rdata pointer-pair arrangement, not decoded code edges.

CONTROLS
  fake token 0xb0cc1d count 0
  fake target 0x6d1771 count 0
  fake target 0x6d0a21 count 0
  source TSV rows 1392706
  result row count 148 (151 lines including 3 appended control lines; result.txt total 151 lines)
  sha256 insn.tsv 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
  sha256 gamemd.exe 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
  CR count 0, backtick count 0 in result.txt, evidence.py and this summary; LF only

REPRODUCTION
  cd /home/t628/projects/ra2-campaign-forge
  python3 _r297am/cardA/evidence.py
  The script performs one streaming TSV pass plus bounded PE seeks and rewrites result.txt deterministically.

TURN COUNT
  requested budget 80 turns; actual tool rounds used: 19 (card read, recon, evidence-script authoring, single evidence run plus verification, format corrections and final checks). Delivered as soon as the reproducible result existed.
