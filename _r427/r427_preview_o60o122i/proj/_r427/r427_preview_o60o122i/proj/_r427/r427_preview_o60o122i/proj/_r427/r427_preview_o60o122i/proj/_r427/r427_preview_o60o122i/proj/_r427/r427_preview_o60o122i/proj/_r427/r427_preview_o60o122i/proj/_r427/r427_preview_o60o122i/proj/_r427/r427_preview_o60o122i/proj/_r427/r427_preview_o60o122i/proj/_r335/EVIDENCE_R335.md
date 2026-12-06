# R335 Static Main Attack Evidence

Round R335, 2026-12-05. Static only. No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference, and no gate or FACT_INDEX edit. Requested harness turns were 80 on each of the three free HY4 cards. Task 2091 used 42 turns with an OVERTIME note of 16.15 minutes against the 8 minute minimum budget; task 2092 used 13 turns with no OVERTIME note in its final report; task 2093 used 11 turns in its final report and 17 turns in harness accounting, with no OVERTIME note. All three tasks succeeded and were reaped in this session.

## Questions and verdicts

Question Q1: Do the indirect slots used by the 0x7cf77f wrapper and the 0x7cf6b1 body resolve to named Win32 APIs, and does the second allocator call at 0x7cd885 transfer the allocator EAX into a field-0x50 object or a named configuration path? Distinguishing observation: PE import names plus thunk bytes support the named API portion; a post-call EAX to ECX move, push, or field-0x50 store in the 0x7cd885 body supports the object-consumer portion. Verdict H2: the API names are confirmed, but the object-consumer portion is absent.

Question Q2: Independently verify the IAT naming and look for field-0x50 or object-family calls in the strict body containing 0x7cd885. Distinguishing observation: named APIs and zero field-0x50 rows support H2; a field-0x50 store or named config call would support H1. Verdict H2.

The earlier R334 uncertainty about the slot raw32 0x00410c70 is now closed by PE import parsing: 0x7e1278 is KERNEL32.dll HeapAlloc with thunk hint 0x0c70 and IAT raw32 700c4100. The same pass resolves 0x7e1298 to HeapCreate with thunk hint 0x0ce2 and IAT raw32 e20c4100, and 0x7e1190 to HeapDestroy with thunk hint 0xff5c and IAT raw32 5cff4000. The strict body 0x7cf77f through 0x7cf79b is 8 rows and calls HeapAlloc at 0x7cf78c. The strict body 0x7cf6b1 through 0x7cf6e8 is 17 rows and calls HeapCreate at 0x7cf6c2, the wrapper at 0x7cf6d1, and HeapDestroy at 0x7cf6e0 on the wrapper failure path.

The strict ret-bounded body containing both 0x7cd87a and 0x7cd885 is 0x7cd80f through 0x7cd90b, 81 decoded rows. The 0x7cd885 call to 0x7cd93c is preceded by push 0x10 at 0x7cd883 and followed by pop ecx at 0x7cd88a; there is no post-call EAX to ECX move, no EAX push acting as a field pointer, and no store to a displacement-0x50 operand anywhere in the body. Immediate stack cleanup pop ecx rows are not treated as EAX transfers. A stricter tail reading from 0x7cd885 to 0x7cd90b has 44 rows and the same zero field-0x50 count.

## Key byte anchors

Corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, physical rows 1392706, parse failures 0. PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000. Relevant IAT raw32 values: 0x7e1278 700c4100, 0x7e1298 e20c4100, 0x7e1190 5cff4000. Instruction raw32: 0x7cf78c ff157812, 0x7cf6c2 ff159812, 0x7cf6e0 ff159011, 0x7cd885 e8b20000. Decoded reference counts over the corpus: 0x7e1278 has 6 rows including 5 calls and 1 jump; 0x7e1298 has 2 rows including 1 call and 1 jump; 0x7e1190 has 4 rows including 1 mov, 1 jump and 2 calls.

## Accounting and hygiene

Main-session rule D recomputation passed 38 of 38 checks in _r335/lead_recompute.py. Auditor support was recomputed independently; the auditor supported H2 and reported two completeness discrepancies that do not change the verdict: executor B omitted the 0x7e1190 rows at 0x7cf6e0 and 0x7cf759 and described the 81-row enclosing function rather than the 44-row tail. Executor A wrote a preliminary H1 line based on a caller transfer flag, but its own decoded rows show no EAX to ECX move and no field-0x50 store, so the lead verdict is H2. Positive controls were HeapAlloc at 0x7e1278, HeapCreate at 0x7e1298, and decoded calls at 0x7cf78c and 0x7cf6c2. Negative controls were fake IAT addresses 0x7e1296 and 0x7e1286 with no import, and fake instruction address 0x7ffffff0 with zero decoded rows. All output files in _r335 are ASCII with zero CR and zero backticks.

## Raw evidence

Executor A: a/collect_r335a.py and a/result.txt. Executor B: b/verify.py and b/result.txt. Auditor: audit/recompute.py, audit/RECOMPUTE.txt and audit/AUDIT.md. Lead recomputation: lead_recompute.py. No gate or FACT_INDEX file was changed.
