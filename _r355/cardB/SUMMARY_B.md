# R355 Card B Summary

## VERDICT

VERDICT H2

H1_SUPPORT 0 H2_SUPPORT 1 H3_SUPPORT 0

## Hashes and controls

TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e match True
PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 match True
TSV physical lines 1392706 expected 1392706 match True parse failures 0
IMAGE_BASE 0x400000 SECTION_COUNT 5
ALL_E8_ROWS_TO_0x7ca090 188
CONTROL_HASHES_AND_ROWCOUNT True
CONTROL_PE_TSV_BYTES_AT_SITES True
CONTROL_FAKE_PASS True
CONTROL_ALL_PASS True
Fake site offsets 0x4a4799, 0x52bbef, 0x52bc61, 0x52bd09 fake-site E8 rows 0 fake-site target rows 0 pass True
Fake target 0x7ca091 matching E8 call rows 0 pass True
Positive control site rows 4

## Site table

site | raw E8 | operands | bytes target | PE/TSV agree | function start | function end | immediate key | post shape
--- | --- | --- | --- | --- | --- | --- | --- | ---
0x4a4798 | e8f3583200 | 0x7ca090 | 0x7ca090 | True | 0x4a4773 | 0x4a4825 | 0x89f990 | test eax, eax; test edi, edi; je +0x8a; je +0x8a
0x52bbee | e89de42900 | 0x7ca090 | 0x7ca090 | True | 0x52bb95 | 0x52c409 | 0x886380 | jns +0x1a
0x52bc60 | e82be42900 | 0x7ca090 | 0x7ca090 | True | 0x52bb95 | 0x52c409 | 0x885780 | jns +0x1a
0x52bd08 | e883e32900 | 0x7ca090 | 0x7ca090 | True | 0x52bb95 | 0x52c409 | 0x885180 | jns +0x1a

## Region and shape counts

DISTINCT_ENCLOSING_REGIONS 2
DISTINCT_POST_CALL_SHAPES 2
REGION_CLASS_SINGLE 0 REGION_CLASS_MULTIPLE 1
SHAPE_CLASS_SINGLE 0 SHAPE_CLASS_MULTIPLE 1
REGION 0x4a4773 0x4a4825
REGION 0x52bb95 0x52c409
SHAPE_CLASS_0 jns +0x1a
SHAPE_CLASS_1 test eax, eax | test edi, edi | je +0x8a | je +0x8a

## Window evidence

### 0x4a4798
PRE_WINDOW_ROWS 12 POST_WINDOW_ROWS 20
All push operands in pre-window:
- PRE_PUSH 0x4a4780 ecx
- PRE_PUSH 0x4a4781 esi
- PRE_PUSH 0x4a478a edi
- PRE_PUSH 0x4a478d 0x300
- PRE_PUSH 0x4a4792 esi
- PRE_PUSH 0x4a4793 0x89f990
Immediate key operands:
- PRE_IMMEDIATE_PUSH 0x4a478d 0x300
- PRE_IMMEDIATE_PUSH 0x4a4793 0x89f990
IMMEDIATE_KEY_OPERAND 0x89f990
Post-call test/cmp and branch rows:
- POST_TEST_CMP 0x4a47a5 test eax, eax
- POST_TEST_CMP 0x4a47af test edi, edi
- POST_BRANCH 0x4a47a7 je 0x4a4822
- POST_BRANCH 0x4a47b1 je 0x4a4822
POST_TEST_CMP_COUNT 2 POST_BRANCH_COUNT 2
Full twelve-before and twenty-after rows are in result.txt under this site block.

### 0x52bbee
PRE_WINDOW_ROWS 12 POST_WINDOW_ROWS 20
All push operands in pre-window:
- PRE_PUSH 0x52bbde 0x300
- PRE_PUSH 0x52bbe8 eax
- PRE_PUSH 0x52bbe9 0x886380
Immediate key operands:
- PRE_IMMEDIATE_PUSH 0x52bbde 0x300
- PRE_IMMEDIATE_PUSH 0x52bbe9 0x886380
IMMEDIATE_KEY_OPERAND 0x886380
Post-call test/cmp and branch rows:
- POST_BRANCH 0x52bbff jns 0x52bc08
POST_TEST_CMP_COUNT 0 POST_BRANCH_COUNT 1
Full twelve-before and twenty-after rows are in result.txt under this site block.

### 0x52bc60
PRE_WINDOW_ROWS 12 POST_WINDOW_ROWS 20
All push operands in pre-window:
- PRE_PUSH 0x52bc49 0x300
- PRE_PUSH 0x52bc5a eax
- PRE_PUSH 0x52bc5b 0x885780
Immediate key operands:
- PRE_IMMEDIATE_PUSH 0x52bc49 0x300
- PRE_IMMEDIATE_PUSH 0x52bc5b 0x885780
IMMEDIATE_KEY_OPERAND 0x885780
Post-call test/cmp and branch rows:
- POST_BRANCH 0x52bc71 jns 0x52bc7a
POST_TEST_CMP_COUNT 0 POST_BRANCH_COUNT 1
Full twelve-before and twenty-after rows are in result.txt under this site block.

### 0x52bd08
PRE_WINDOW_ROWS 12 POST_WINDOW_ROWS 20
All push operands in pre-window:
- PRE_PUSH 0x52bccf 0x885780
- PRE_PUSH 0x52bceb 0x300
- PRE_PUSH 0x52bd02 eax
- PRE_PUSH 0x52bd03 0x885180
Immediate key operands:
- PRE_IMMEDIATE_PUSH 0x52bccf 0x885780
- PRE_IMMEDIATE_PUSH 0x52bceb 0x300
- PRE_IMMEDIATE_PUSH 0x52bd03 0x885180
IMMEDIATE_KEY_OPERAND 0x885180
Post-call test/cmp and branch rows:
- POST_BRANCH 0x52bd19 jns 0x52bd22
POST_TEST_CMP_COUNT 0 POST_BRANCH_COUNT 1
Full twelve-before and twenty-after rows are in result.txt under this site block.

## IAT resolution

IAT_CALL_ROWS_IN_WINDOWS 0
IAT_RESOLVED 0 IAT_UNRESOLVED 0
IAT_DETAIL NONE
DLL/function/hint are zero because there are no IAT calls in the emitted windows; no absent entry was invented.

## Method and turns

One bounded streaming TSV pass, one bounded PE parse, one output write per evidence.py. No gamemd.exe launch, no whole-text detail disassembly.
Requested budget 80 turns; actual main-session turns used at summary time: 10.
