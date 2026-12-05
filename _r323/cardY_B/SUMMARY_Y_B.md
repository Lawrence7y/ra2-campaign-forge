R323Y Card B - SUMMARY
======================

Verdict: H1

Question: the two scalar stores at 0x66714a (dword ptr [esi + 0x13e8], ebx) and
0x667157 (dword ptr [esi + 0x13ec], ebp) sit between two 0x477db0 constructor
slots. Are they intra-object tail fields of the same ESI parent, or separate
vtable writes?

The emitted static evidence supports H1: both stores write to the same ESI base
object in the strict parent body 0x665647..0x667a26. The source registers are the
running ebx and ebp values already used in the same [esi + displacement] tail-field
store sequence (0x6670xx through 0x66715d); no fresh heap call or stack-object
destination for ebx/ebp appears in the bounded 64-row source window. The two
constructor calls at 0x66713a and 0x66715d take ECX derived from ESI object
offsets (0x13c8 and 0x13f0), while the scalar stores themselves target ESI tail
offsets 0x13e8 and 0x13ec, not a vtable pointer slot.

Under the card rules, the absence of reads does not change field classification.
No runtime execution-order or object-identity inference is made.

EVIDENCE COUNTS
---------------
Corpus rows: 1392706
Parent body rows: 1628 (0x665647..0x667a26)
Simple memory operands parsed in body: 1164
Window half-width: 64 physical body rows
Store 0x66714a window: body rows 1235..1363 (0x667001..0x6672f3), 129 rows,
  125 matching ebx/ebp/ecx/esi access rows printed
Store 0x667157 window: body rows 1238..1366 (0x66700e..0x667309), 129 rows,
  125 matching ebx/ebp/ecx/esi access rows printed
[esi + 0x13e8]: rows=1, read count=0, write count=1
[esi + 0x13ec]: rows=1, read count=0, write count=1
Nearest prior source-register write inside each window: none for ebx, none for ebp.
  The source values are not defined inside the emitted window; their visible
  provenance is the same parent-body ESI tail-store flow, not a fresh heap or
  stack object. No H2 evidence was emitted.

PE ANCHORS
----------
Image base: 0x400000, section .text, 64-byte bounded reads.
0x66714a: RVA 0x26714a, file offset 0x26714a.
  64 bytes: 899ee81300008d8ef01300005389aeec130000e84e0ce1ffc786f0130000d84d7e00899e10140000899e14140000899e1814000089ae1c140000899e20140000
  +00 little-endian dword: 0x13e89e89 (bytes 89 9e e8 13)
0x667157: RVA 0x267157, file offset 0x267157.
  64 bytes: 89aeec130000e84e0ce1ffc786f0130000d84d7e00899e10140000899e14140000899e1814000089ae1c140000899e2014000089ae24140000b90000e03f899e
  +00 little-endian dword: 0x13ecae89 (bytes 89 ae ec 13)

CONTROLS
--------
Positive: store row 0x66714a exists; exact bytes 899ee8130000 match.
Positive: store row 0x667157 exists; exact bytes 89aeec130000 match.
Positive: both expected store rows found in strict body.
Negative: fake displacement 0x13e9 exact [esi+disp] operands = 0 (expected 0).
Negative: fake displacement 0x13ed exact [esi+disp] operands = 0 (expected 0).
Negative: fake store address 0x66714b exact row count = 0 (expected 0).
Negative: fake store address 0x667158 exact row count = 0 (expected 0).
Output controls: corpus sha256 verified True; PE sha256 verified True.

HASHES
------
Corpus: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
  expected and actual sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
  expected and actual sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476

FILE HYGIENE
------------
evidence.py: 344 LF lines, 0 CR bytes, 0 backticks.
result.txt: 360 LF lines, 0 CR bytes, 0 backticks.
SUMMARY_Y_B.md: LF only, 0 CR bytes, 0 backticks.

TURN COUNT
----------
Requested: 80 turns.
Actual: 11 assistant turns (card read, script authoring, one fix, one full run,
  two evidence reads, three diagnostic/fix runs, summary write).
No gamemd.exe execution; only bounded TSV streaming and bounded PE reads.
