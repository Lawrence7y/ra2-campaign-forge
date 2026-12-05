S351-R351-A SUMMARY

VERDICT: H3
SCOPE: static evidence only. This summary makes no runtime claim, no claim that any branch is taken, no claim that an object is actually freed, and no inference beyond emitted rows.

QUESTION
At 0x7cda3c, the ret-bounded caller at 0x7cd9f4..0x7cda55 calls 0x7c93e8 after branch 0x7cda30 jne 0x7cda3c. Determine whether body 0x7c93e8 is a destructor-style release, an alternative initializer, or neither, using static bytes only.

BODY RANGE
Exact range: 0x7c93e8..0x7c9416
Row count: 20
First row: 0x7c93e8 push esi
Final row: 0x7c9416 ret
Boundary check: starts at requested function entry and is ret-bounded.

BODY ROWS
0x7c93e8 56 push esi
0x7c93e9 8b742408 mov esi, dword ptr [esp + 8]
0x7c93ed 85f6 test esi, esi
0x7c93ef 743d je 0x7c942e
0x7c93f1 6a09 push 9
0x7c93f3 e8fd450000 call 0x7cd9f5
0x7c93f8 56 push esi
0x7c93f9 e8bf630000 call 0x7cf7bd
0x7c93fe 59 pop ecx
0x7c93ff 85c0 test eax, eax
0x7c9401 59 pop ecx
0x7c9402 7413 je 0x7c9417
0x7c9404 56 push esi
0x7c9405 50 push eax
0x7c9406 e8dd630000 call 0x7cf7e8
0x7c940b 6a09 push 9
0x7c940d e844460000 call 0x7cda56
0x7c9412 83c40c add esp, 0xc
0x7c9415 5e pop esi
0x7c9416 c3 ret

CALL GRAPH
Direct calls: 4
Indirect IAT calls in body: 0
0x7c93f3 call 0x7cd9f5, relative target computed and matched, immediate preceding push is 9.
0x7c93f9 call 0x7cf7bd, relative target computed and matched, preceding push is esi.
0x7c9406 call 0x7cf7e8, relative target computed and matched, preceding pushes are esi and eax.
0x7c940d call 0x7cda56, relative target computed and matched, preceding push is 9.
Call graph to interesting addresses:
0x7cd9f5 reached by direct call at 0x7c93f3 with immediate key 9.
0x7cf7bd reached by direct call at 0x7c93f9 with esi as operand.
0x7cf7e8 reached by direct call at 0x7c9406 after the instruction row test eax,eax at 0x7c93ff; static rows do not establish branch taken or not taken.
0x7cda56 reached by direct call at 0x7c940d with immediate key 9; a second push 9 at 0x7c9417 precedes call 0x7cda56 at 0x7c9419, which is outside the requested 0x7c93e8..0x7c9416 body.
0x7e127c is not called from the body. It appears as the indirect IAT call dword ptr [0x7e127c] at 0x7c9428, outside the body, on the path entered by je 0x7c942e.

PUSH OPERANDS
Push count in body: 8
0x7c93e8 push esi is prologue stack usage, not a call argument in this body.
0x7c93f1 push 9 precedes call 0x7cd9f5.
0x7c93f8 push esi precedes call 0x7cf7bd.
0x7c93fe pop ecx is not a push.
0x7c9401 pop ecx is not a push.
0x7c9404 push esi precedes call 0x7cf7e8.
0x7c9405 push eax precedes call 0x7cf7e8.
0x7c940b push 9 precedes call 0x7cda56.
No other push rows exist in the exact body.

BRANCH TABLE
Branch count in body: 2
0x7c93ef je 0x7c942e, target outside exact body.
0x7c9402 je 0x7c9417, target outside exact body.
There is no jne row and no direct branch edge from this body to 0x7cd9f5, 0x7cf7bd, 0x7cf7e8, 0x7cda56 or 0x7e127c. Those addresses are reached, if execution enters the relevant block, through call rows. Static evidence does not establish that any branch is taken.

STORE TABLE
Store count in body: 0
No store writes into table-family address 0x87c2a8.
No store writes into an esi plus displacement object.
The body has no store instruction whose first operand is a memory destination.

IAT RESOLUTION
IAT calls in exact body: 0
IAT DLL: 0
IAT function: 0
IAT hint: 0
IAT slot value: 0
The indirect IAT call dword ptr [0x7e127c] is at 0x7c9428, outside the exact body. Its resolution is not used to classify this body.

VERDICT REASONING
H1 evidence present: the body consumes a nonzero table-slot-like argument in esi, re-enters the 0x7cd9f5 table family through a direct call with immediate key 9, calls 0x7cf7bd after a test esi,esi nonzero condition, and contains the static sequence test eax,eax followed by a conditional jump and a later call to 0x7cf7e8.
H1 evidence missing: no separate release/free routine is reached by a direct call in the exact body, no IAT call exists in the exact body, and the body ends without any store or import-resolved release operation. The only IAT call near the function, 0x7e127c, lies outside the requested ret-bounded body and is reached only through the je 0x7c942e path.
H2 evidence absent: the body contains zero stores, no 0x87c2a8-based destination, no esi plus displacement destination, and no IAT call in the exact body. There is no static write that publishes a new table entry or initializes an 0x18-byte allocation.
Therefore static bytes support only a partial H1-like call pattern and negate H2, but do not satisfy the complete distinguishing observation required for H1. The verdict is H3 because the release/free part of H1 is not present in the exact body and the static evidence is insufficient to distinguish the full candidates.

CONTROLS
Hashes: TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, expected match 1.
Hashes: PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, expected match 1.
Row count: TSV physical lines 1392706, expected match 1.
Parse failures: 0.
PE image base: 0x400000, expected match 1.
PE and TSV bytes agree at all 4 call addresses: 1.
PE and TSV bytes agree at all 0 store addresses: 1, vacuous.
Direct relative target recomputation matches at all 4 call addresses: 1.
Fake target one byte after each real call: 0x7c93f4 decodes std with no operands, distinct from call 0x7cd9f5; 0x7c93fa decodes mov edi, 0x59000063, distinct from call 0x7cf7bd; 0x7c9407 decodes frstor dword ptr [ebx], distinct from call 0x7cf7e8; 0x7c940e decodes inc esp, distinct from call 0x7cda56.
Fake store controls: no real store exists, so store fake controls are absent; this is explicitly zero.
Positive controls: tsv_hash_matches 1; pe_hash_matches 1; tsv_row_count_matches 1; body_starts_at_0x7c93e8 1; body_ends_with_ret 1; all_call_pe_tsv_bytes_match 1; all_store_pe_tsv_bytes_match 1; all_direct_relative_targets_match 1.
Negative controls: all_fake_call_controls_distinct 1; no_real_store_copies_to_0x87c2a8 1; no_real_store_copies_to_esi_disp 1.

FILES
_r351/cardA/evidence.py size 24385 bytes, sha256 542fd14b104cfea63f3b73afb7e539abe5fd4b6fede738dd1b9cbc7f97b520f3, 697 LF lines, CR count 0, backtick count 0.
_r351/cardA/result.txt size 9535 bytes, sha256 2cd9d229bd8a7c6833661d2d038c9d06ee1cb00c5d87f6c9e0eb50d8667e12fd, 120 LF lines, CR count 0, backtick count 0.
_r351/cardA/SUMMARY_A.md is LF only, CR count 0, backtick count 0.

TURN COUNT
Requested budget: 80 turns.
Actual turns used by this executor before writing the final summary: 5 tool calls plus 1 file write; exact harness accounting unavailable.
