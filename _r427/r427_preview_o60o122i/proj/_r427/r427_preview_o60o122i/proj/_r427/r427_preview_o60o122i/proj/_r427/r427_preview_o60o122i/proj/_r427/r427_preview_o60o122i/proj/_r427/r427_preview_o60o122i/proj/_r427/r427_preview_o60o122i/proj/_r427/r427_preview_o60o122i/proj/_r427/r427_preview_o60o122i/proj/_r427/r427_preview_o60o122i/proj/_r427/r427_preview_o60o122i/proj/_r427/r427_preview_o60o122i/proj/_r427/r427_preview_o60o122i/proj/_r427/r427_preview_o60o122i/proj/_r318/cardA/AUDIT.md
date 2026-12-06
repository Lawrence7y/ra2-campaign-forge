# R318 Card A - AUDIT

Question: whether the push 0x140 sites at 0x595d04, 0x595d78 and 0x595ddb are direct or near callers supplying the byte-size argument to the A or B tail families, or belong to an unrelated chain.

## Method

evidence.py performs one bounded pass over _r281_lead/insn.tsv for the surrounding rows and inbound E8 census. PE reads are bounded and anchored by pefile. Capstone CS_MODE_32 with detail=True is applied only to three 192-byte windows, one centered on each push site. No dynamic execution and no whole-text detail disassembly were performed. One invocation writes run_output.txt and evidence.json and prints every anchor, decoded instruction, xref row, stack row, source row and control result.

## Measured facts

- PE SHA256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- TSV SHA256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- ImageBase: 0x400000; all three sites and all five named tail addresses are in .text.
- Exact bytes at 0x595d04, 0x595d78 and 0x595ddb: 6840010000 each.
- Exact known tail bytes: 0x7c8e17 is 6a01; 0x7c9430 is ff35c482b700.
- Each window contains 5, 6 and 6 valid direct calls respectively.
- All three sites lie in one enclosing routine starting at 0x595ce0, after ret at 0x595cd2 and NOP padding.
- Raw signed-rel32 and Capstone-validated direct targets agree. The consuming calls are:
  - 0x595d04 -> 0x595d11 E8 rel32 0x2311 -> 0x7c8e17
  - 0x595d78 -> 0x595d7d E8 rel32 0x2330 -> 0x7c8e17
  - 0x595ddb -> 0x595de0 E8 rel32 0x2332 -> 0x7c8e17
- None of the three windows has a direct E8 target of 0x7c8df0, 0x7c93e8, 0x7c9430, 0x7c9442 or the fake 0x7c9443.
- Inbound E8 census for 0x7c9442: exactly 2 callers, 0x7c8e1d (A tail) and 0x7c943a (B tail); neither is a push site or an instruction in the 0x595ce0 routine.
- A tail 0x7c8e17: push 1, then push dword ptr [esp+8], then call 0x7c9442.
- B tail 0x7c9430: push dword ptr [0xb782c4], then push dword ptr [esp+8], then call 0x7c9442.
- Allocator 0x7c946e begins with push esi then push edi, so its size argument at [esp+8] is the second stack dword supplied by the tail caller. Through the A tail that second dword is 0x140 from each push site. Through the B tail it is the caller's second stack argument.
- Stack simulation from each decode window: the push site is the top-of-stack argument immediately before the consuming call; relative caller argument indices are 6, 2 and 2 from the chosen window origins.
- Bounded 64-instruction reverse searches found no 0x140 load other than sibling push sites and no [0xb782c4] load. Forward searches found the consuming call first in each case.
- Fake 0x595d05 does not start with 6840010000; fake target 0x7c9443 and fake global 0xb782c5 have no validated hits in the tested roles.

## Verdict

H1. The three push 0x140 sites are near callers of the A tail 0x7c8e17. They supply the caller stack argument that the A tail forwards as the second dword to 0x7c9442, which after allocator prologue is the [esp+8] byte-size value. They are not direct callers of 0x7c9442 and do not use the B tail 0x7c9430.

## Controls

All positive and negative controls in run_output.txt report PASS: three push byte checks, three valid-call-in-window checks, two known tail byte checks, fake push address, fake call target and fake global. run_output.txt has zero backticks and zero CR bytes; evidence.json parses as valid JSON.
