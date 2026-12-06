R357 CARD B SUMMARY

VERDICT H2

QUESTION
Do the six DIRECT_E8_CALL targets and six LOCAL_REGISTER_OR_STACK_ONLY targets at the 0x7ca090 region correspond to two distinct function objects, or one object split by branch-local code shape?

ANSWER
Static evidence supports one object. All twelve targets lie inside a single ret-bounded region 0x7ca090..0x7ca226, with four ret rows (0x7ca1ee, 0x7ca1fa, 0x7ca20c, 0x7ca226). No repeated direct-call or IAT-resolved import signature separates the two groups: both groups' enclosing-function windows contain the same single E8 target 0xf07d1e7e, which has no IAT match. The R356 DIRECT_E8_CALL signature is branch-local code shape, not evidence of a second function start or end.

TWELVE TARGETS
TARGET	SIGNATURE	SLOT_ADDR	SLOT_BYTES_LE	SLOT_VALUE	EXACT_ROW	FUNC_START	FUNC_END
0x7ca12c	LOCAL_REGISTER_OR_STACK_ONLY	0x7ca0f8	2ca17c00	0x7ca12c	YES	0x7ca090	0x7ca226
0x7ca150	LOCAL_REGISTER_OR_STACK_ONLY	0x7ca0fc	50a17c00	0x7ca150	YES	0x7ca090	0x7ca226
0x7ca194	LOCAL_REGISTER_OR_STACK_ONLY	0x7ca184	94a17c00	0x7ca194	YES	0x7ca090	0x7ca226
0x7ca19c	DIRECT_E8_CALL	0x7ca180	9ca17c00	0x7ca19c	YES	0x7ca090	0x7ca226
0x7ca1a4	DIRECT_E8_CALL	0x7ca17c	a4a17c00	0x7ca1a4	YES	0x7ca090	0x7ca226
0x7ca1ac	DIRECT_E8_CALL	0x7ca178	aca17c00	0x7ca1ac	YES	0x7ca090	0x7ca226
0x7ca1b4	DIRECT_E8_CALL	0x7ca174	b4a17c00	0x7ca1b4	YES	0x7ca090	0x7ca226
0x7ca1bc	DIRECT_E8_CALL	0x7ca170	bca17c00	0x7ca1bc	YES	0x7ca090	0x7ca226
0x7ca1cf	DIRECT_E8_CALL	0x7ca16c	cfa17c00	0x7ca1cf	YES	0x7ca090	0x7ca226
0x7ca1f0	LOCAL_REGISTER_OR_STACK_ONLY	0x7ca1dc	f0a17c00	0x7ca1f0	YES	0x7ca090	0x7ca226
0x7ca1fc	LOCAL_REGISTER_OR_STACK_ONLY	0x7ca1e0	fca17c00	0x7ca1fc	YES	0x7ca090	0x7ca226
0x7ca210	LOCAL_REGISTER_OR_STACK_ONLY	0x7ca1e4	10a27c00	0x7ca210	YES	0x7ca090	0x7ca226

ENCLOSING FUNCTION STATISTICS
FUNCTION	0x7ca090..0x7ca226
MEMBERS	all twelve targets
WINDOW_ROWS	143 (hard cap 320, not reached)
DIRECT_E8_CALLS	0xf07d1e7e = 1
IAT_RESOLUTION	0xf07d1e7e NO_IAT_MATCH
ABSOLUTE_GLOBAL_WRITES	0
VTABLE_STYLE_INDIRECT_CALLS	0
STACK_FOOTPRINT	PUSH_COUNT 4, SUB_ESP_BYTES 0
RET_BYTES	0x7ca1ee:c3 0x7ca1fa:c3 0x7ca20c:c3 0x7ca226:c3

DIRECT GROUP E8 HIST	0xf07d1e7e = 6 (same enclosing window counted per member)
LOCAL GROUP E8 HIST	0xf07d1e7e = 6 (same enclosing window counted per member)
REPEATED_E8_ONLY_IN_DIRECT	NONE

XREF COUNTS (SECOND INDEPENDENT STATISTIC)
START	TOTAL	E8	E9	FF25
0x7ca090	188	188	0	0
The 188 E8 rows were independently confirmed with a separate bounded grep. No E9 or FF 25 xrefs to the function start.

CONTROLS
HASHES	PASS (TSV 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, PE 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476)
ROWS	PASS (1392706 physical lines, 0 parse failures)
PE_TSV_BYTES	PASS (12/12 first-byte agreement at target addresses)
FAKE_CONTROL_GATE_COUNT	24/24 PASS (nearest row-free slot offset plus target+1 for each of twelve targets)
FAKE_CONTROL_PASS_COUNT	19/25 (literal slot+1 and start+1 controls; six disclosed collisions with real corpus rows in the overlapped literal-pool region, not used to gate verdict)
NO_RUNTIME_CLAIM	TRUE
NO_BRANCH_TAKEN_CLAIM	TRUE
NO_INVENTED_SYMBOL	TRUE

HASHES
TSV	3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
PE	73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
PRIOR	sha256 recorded in result.txt section 1

TURN COUNT
Requested 80. Actual turns used: approximately 20 (card read, prior-result analysis, script authoring, five script revisions, summary). No runtime task launched. No forbidden files touched.

FILES
_r357/cardB/evidence.py
_r357/cardB/result.txt
_r357/cardB/SUMMARY_B.md
All LF only, zero CR, zero backticks.
