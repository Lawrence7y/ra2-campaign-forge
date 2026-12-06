# R333 Static Main Attack Evidence

Round R333, 2026-12-05. Static only. No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference, no gate or FACT_INDEX edit. Cards R333-A, R333-B and R333-AUD requested 80 turns each. Free HY4 task 2082 used 63 turns, task 2083 used 39 turns and auditor task 2084 used 24 turns, all with no OVERTIME.

## Questions and verdicts

Q1: does the push 0x1c, call 0x7cd93c, pop ecx sequence preceding the 0x7cd87a call to 0x7d1386 allocate a fixed-size 0x1c record and pass its pointer to 0x7d1386 as a known object family member. Distinguishing observation: allocator-like behavior in 0x7cd93c with a 0x1c size class and an explicit transfer of the returned pointer to ECX at 0x7cd87a would support H1; failure of the pointer transfer supports H2. Verdict H2. The strict body of 0x7cd93c is 0x7cd93c through 0x7cd95f, 9 rows, bounded by the preceding ret at 0x7cd93b. It calls 0x7d5ef8 and 0x7d5f31, and 0x7d5f31 consults a size-class table at 0x87cba8 that contains 0x1c, so allocator-like behavior and a 0x1c class are present. But the sequence at 0x7cd872 push 0x1c, 0x7cd874 call 0x7cd93c, 0x7cd879 pop ecx ends with pop ecx as cdecl argument cleanup, leaving ECX equal to 0x1c, not the EAX return value. No mov eax to ecx or equivalent appears between 0x7cd874 and 0x7cd87a. The 0x7d1386 strict body 0x7d1386 through 0x7d13d5 has 29 rows and uses push arguments and EAX indirect calls, with no captured ECX object pointer.

Q2: do globals 0x87c584, 0xb78b9c and 0xb782c4 used by the retry callback bodies have decoded writers or call-path references tying them to the allocation helper 0x7c9442 and its internal 0x7c946e call. Distinguishing observation: decoded writers plus helper-body or call-path references would support H1; zero writers and zero such references would support H2. Verdict H1. The whole-corpus census gives 5, 17 and 3 decoded references respectively. There is one decoded writer each for 0x87c584 at 0x7cf778 and 0xb78b9c at 0x7cf6ca; 0xb782c4 has zero writers but its read at 0x7c9430 sits in the five decoded rows before the direct call to 0x7c9442 at 0x7c943a. Inside the strict body of 0x7c946e, 0x7c9473 reads 0x87c584 and 0x7c94ad pushes 0xb78b9c. PE anchors show 0x87c584 mapped to .data with raw32 0x000003f8, not a helper pointer, while 0xb78b9c and 0xb782c4 are uninitialized. The tie is therefore by decoded writers and helper-body or call-path references, not by initialized pointer values. The 0xb782c4 evidence is weaker because its push is likely the second argument, but H1 stands independently on the other two globals.

## Key byte anchors

PE raw32 at 0x7cd872 is 6a1ce8c300000059, at 0x7cd874 is e8c300000059e807, at 0x7cd87a is e8073b000085c075, at 0x7cd93c is 833d3082b7000175 and at 0x7d1386 is 56e8d4c5ffffff15. Corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, physical rows 1392706, parse failures 0. PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000.

## Accounting and hygiene

Main-session rule D recomputation reached 28/28 positive assertions and 5/5 negative controls. One executor label correction was made: card A reported the preceding ret of 0x7cd93c as 0x7cd930, but the decoded ret is 0x7cd93b; the strict body start 0x7cd93c, row count 9 and verdict are unchanged. The auditor returned 8/8 AGREE on its own checklist. All R333 card and invariant files have zero CR and zero backticks; the recompute script contains one backtick only as a byte-comparison literal. No orphan process remained after the wait command completed.

## Raw evidence

Full one-pass dumps are in a/result.txt and b/result.txt, the audit in audit/AUDIT.md, the lead recomputation in lead_recompute.py, and the delivered summaries in the task wait output.
