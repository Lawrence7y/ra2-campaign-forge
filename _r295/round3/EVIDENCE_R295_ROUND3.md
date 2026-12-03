# R295 round3 evidence: vptr origin at 0x7ac571 and the six 0x5d7590 callers

## Setup and integrity
- Work dir: /home/t628/projects/ra2-campaign-forge
- PE: ra2bench/gamemd.exe, ImageBase 0x400000, sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- Corpus: _r281_lead/insn.tsv, sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 lines
- All scans used the corpus TSV only (no md.disasm detail=True over .text). All background commands used timeout. No gamemd.exe process was started; no orphan scripts remain.

## Question 1 (card A, task 1424): origin of the vptr used at 0x7ac571
H1: the object at the 0x7ac571 call dword ptr [esi] is the same one initialized by the sole immediate store mov [esi],0x7ee350 at 0x5c1530 (in the 0x5c1470 initializer).
H2: it comes from a distinct store or propagation path.
Discriminating observation: exact set of immediate stores of 0x7ee350, the enclosing functions, and any static direct-call path shared between the store site and the call site.
Verdict: H2.
- Corpus lines with mov* and operand literal 0x7ee350: 1, namely line 630477, VA 0x5c1530, bytes c70650e37e00, mov dword ptr [esi], 0x7ee350.
- Function containing the store: ret at 0x5c1465, function start 0x5c1466 (the card's 0x5c1470 is 10 bytes inside it).
- Call site 0x7ac571: line 1313947, bytes ff16, operand dword ptr [esi]; unique.
- Its enclosing function: ret at 0x7ac4f0, start 0x7ac4f1.
- In the 80-line window ending at 0x7ac571, the most recent esi write is line 1313942, VA 0x7ac563, 8bb780000000 mov esi, dword ptr [edi+0x80]. The object pointer is reloaded from a field of edi inside the caller, not carried from the initializer's esi.
- Same window: 0 occurrences of literal 0x7ee350, 0 direct E8 calls to 0x5c1470.
- Whole-corpus E8/E9 edges: 71538 decoded, 8536 distinct targets. Into 0x5c1470: 1 caller (0x5d82e1, e88a91feff, line 666546). Into 0x7ac4f1: 0. Common direct callers: 0.
- Controls: fabricated VA 0x12345678 has 0 corpus lines and 0 aligned PE dwords; fabricated vtable 0x7ee354 has 0 immediate stores. All controls PASS; script exit 0.
- Interpretation: there is no static direct-call path linking the initializer store to this caller, and the call site reloads its own esi. H1 is not supported; the runtime object identity is not claimed (left to win-main).

## Question 2 (card B, task 1425): are the six callers of 0x5d7590 one dispatcher
H1: one common enclosing function (dispatcher); H2: distinct functions.
Discriminating observation: enclosing-function clusters by ret boundary, caller stride, and normalized 12-line windows.
Verdict: H1 (one common function), with the semantic qualifier below.
- E8 edges to 0x5d7590: exactly 6; callers 0x5d7d5a, 0x5d7d86, 0x5d7db2, 0x5d7dde, 0x5d7e0a, 0x5d7e36 (lines 666034/43/52/61/70/79). E9 edges: 0. All decoded targets exist as exact corpus VAs.
- Function boundary: ret at 0x5d7cd6 (line 665987), literal rule start 0x5d7cd7, end 0x5d7e49 (ret, line 666085). All six callers in one cluster. Backward distances: 47, 56, 65, 74, 83, 92 lines.
- Byte deltas between consecutive callers: 44, 44, 44, 44, 44 (0x2c each).
- 12-line windows: caller 1 includes a loop tail; callers 2..6 share an identical normalized signature (lea/lea/call/lea/call/lea/mov imm/push imm/lea/lea/call). An unrolled fixed-stride sequence, not six semantically independent call sites.
- Inside the enclosing function: 21 E8 calls, repeating pattern 0x7b4630 -> 0x5d7590 -> 0x7b46f0 five times plus prologue 0x5d86d0, 0x7c978a, 0x5d5ac0. Every target cross-checks as a corpus VA.
- Auditor nuance (confirmed by lead recalc): the bytes at 0x5d7cd7..0x5d7cdf are nop padding (90). The real prologue is at 0x5d7ce0 (83ec1c). The card's literal ret-then-next-instruction rule is stable (cluster = 1 under three boundary rules), but the semantic statement is that the six calls lie in one unrolled continuous body starting at 0x5d7ce0. Do not read this as six semantic-free callers.
- Controls: fabricated VA 0x12345678 absent; fabricated target 0x5d7591 has 0 edges; fabricated start 0x12345670 has 0 callers. All PASS; script exit 0.

## Cross-family audit and lead recalc
- free exec task 1424 (hy4flash-free): 35 turns, 332 s, no OVERTIME, cardA.py/cardA.txt/SUMMARY_A.md, DONE-A H2.
- free exec task 1425 (hy4flash-free): 13 turns, 167 s, no OVERTIME, cardB.py/cardB.txt/SUMMARY_B.md, DONE-B H1.
- deepseek audit task 1426 (role audit, 28 turns, 326 s, no OVERTIME): 8/8 claims PASS, 7/7 self-tests PASS; produced audit.py/audit.txt/AUDIT_R295_ROUND3.md; noted the nop-padding nuance above and a file-timing observation (cardA.txt was still being written at audit start; final snapshot stable).
- Lead recalc (rule D): _r295/round3/lead/lead_recalc.py re-derived all numbers from PE + corpus independently of card and audit text: 35/35 PASS, including the nop-padding nuance. Output _r295/round3/lead/lead_recalc.txt.

## Gate and discipline
- check_disc.py exit 1 with 2 FAIL (C16 sections 348/350 below floor; C16b 33 unpinned ids, e.g. 416..423), current state not backfilled. C19/C20 green (pointer R17_R131_FACTINDEX_V657, sha 54ba09d8, 571709 bytes, three-way realpath agreement).
- Board archived the two oldest sections (R293AE, R293AF) to BOARD_ARCHIVE.md before writing; BOARD_ARCHIVE CR remains 2952, STATUS_BOARD CR remains 0.
- No FACT_INDEX promotion attempted: these are static negatives/context findings, not new pinned fact rows; promotion requires the version-directory + pointer + gate repin flow, deferred to a dedicated ledger card.
- Runtime object identity, container values and dynamic landing points remain win-main tasks. No meta-audit topics touched. Dead lines not revisited.
