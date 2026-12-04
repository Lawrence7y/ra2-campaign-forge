# R300 static body evidence: helper target family and shared global ownership

## Question and distinguishing observation

Q1: are the five outgoing targets of generic helper 0x7c970c (0x7cbec1, 0x7cbeca, 0x7d107d twice, 0x7d0f45) ordinary generic runtime helpers, or is any one an allocator or vtable writer that would make 0x7c970c a construction path? Distinguishing observation: strict ret/jmp-followed bodies, decoded E8 in-edge census, allocator patterns and immediate vptr writes.

Q2: do callees 0x7d107d and 0x7d0f45 write shared globals 0xb78bc0 and 0xb78bbc as a global allocation-list update? Distinguishing observation: absolute writes in their strict bodies compared with the known heap backend 0x7cf6b1 and 0x7cf77f.

## Inputs

PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows. Symbols sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688. Image base 0x400000. All reads are bounded PE reads plus one streaming TSV pass. No gamemd launch and no whole-text detail disassembly.

## Q1 results

The five decoded call rows in 0x7c970c body are at 0x7c970d to 0x7cbec1, 0x7c9718 to 0x7d107d, 0x7c9736 to 0x7d107d, 0x7c9745 to 0x7d0f45 and 0x7c9781 to 0x7cbeca; all five rel32 destinations recompute to the stated targets. Strict bodies have 4, 4, 19, 17 and 4 decoded rows, all bounded by ret. None has a sub esp pattern, none has an offset 0x5518 operand and none has a 0x7exxxx immediate vptr write. Full-corpus exact E8 in-edge counts for the four distinct targets are zero. PE 32-byte anchors at each target are nonempty and match their decoded first instructions. Fake targets 0x7cbec2, 0x7d107e and 0x7d0f46 have zero exact E8 in-edges. Verdict H2: the five targets are generic local helper thunks, not allocator or vtable writers.

## Q2 results

The corpus has exactly 10 operand hits for 0xb78bc0 and 6 for 0xb78bbc. All 16 sit in the 0x7c970c family: 0x7c9712, 0x7c971d, 0x7c9724, 0x7c973f, 0x7c9755, 0x7c975b, 0x7c9761, 0x7c976c, 0x7c9778, 0x7c97a9, 0x7c97b7, 0x7c97c0, 0x7c97c5 and four rows at 0x7cbe56 through 0x7cbe78. Strict bodies of 0x7d107d (19 rows, 44 bytes), 0x7d0f45 (17 rows, 32 bytes), 0x7cf6b1 (17 rows, 56 bytes) and 0x7cf77f (8 rows, 29 bytes) contain zero references to either global. Fake globals 0xb78bc1 and 0xb78bbd have zero operand hits. Verdict H2: the two callees do not write the shared globals; the writes belong to the 0x7c970c and 0x7cbec1 helper family and are not evidence that 0x7d107d or 0x7d0f45 update a global allocation list.

## Lead recomputation

Script _r300/lead/lead_recompute.py made one streaming TSV pass and bounded PE reads. Result 52 PASS, 0 FAIL over PE and TSV hashes, row count, body bounds, outgoing edges, pattern exclusions, PE anchors, fake controls, global census and four-piece state. No runtime claim, no object identity, no gate or FACT_INDEX edit.

## Additional independent IAT check

pefile import-table parse resolves 0x7e12a0 to KERNEL32.dll HeapSize, 0x7e1278 to HeapAlloc, 0x7e12a4 to HeapReAlloc, 0x7e1298 to HeapCreate, 0x7e1190 to HeapDestroy, 0x7e1290 to VirtualFree and 0x7e127c to HeapFree. These are import-address resolutions only and do not change the global-write verdict.

## Dispatch and wait record

Two free executor cards were dispatched with requested budget 80 each: task 1755 card S305-R37-A and task 1756 card S305-R37-B, provider magpie-anthropic model work/cn:hy4flash-free. Both wrote final artifacts and their child processes exited. Card A final stable result body verdict H2 with all five targets having iat_heap_api_calls 0 and local_allocator_helper_calls 0, 242 lines, CR 0, backticks 0. The wait_subagents call remained blocked after both child processes exited and a bounded retry returned exit 124 with no output; no OVERTIME marker was captured from the harness, so no overtime claim is made. Card A summary reports 12 actual turns and card B summary reports 15 actual turns, both short of the requested 80. All subagent claims used here were independently recomputed by the lead script and IAT check.

Lead script final check after four-piece append: 52 PASS 0 FAIL with updated expected LF counts. All invariant CR values remain correct.
