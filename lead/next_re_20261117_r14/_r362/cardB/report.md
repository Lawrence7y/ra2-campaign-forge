# R362 Card B report

VERDICT: H1

Reason: the consumer at 0x77c960 loads the signed count from 0x00b76980 and the base pointer from 0x00b76988, computes `ecx = eax + esi*4`, and calls 0x7b46f0 with that computed element address in ECX. The callee body reads `dword ptr [esi]` and then writes zero to the same `[esi]`. Thus it clears a dword slot in a 4-byte-stride array, not a standalone handle scalar.

Exact observed numbers:
- .text operand xrefs: 0x00b76980=30, 0x00b76988=12, call 0x7b46f0=791, call/reference 0x77c960=1.
- fake controls: 0x00b76980 ^ 0x5A5A5A5A = 0x5aed33da count=0; 0x7b46f0 ^ 0x3C3C3C3C = 0x3c477acc count=0.
- data flow: scale-4 LEA rows=1; call-to-0x7b46f0 rows=1; callee dword-read rows=1; callee zero-write rows=1.
- positive controls: real target xrefs nonzero=True; fake controls zero=True.
- mapping assertions: 5 selected VAs accepted; one-past-window rejects recorded in evidence.txt.

Artifacts: verify_handle.py, evidence.txt, handle_slice.json.
Requested turns: 80. Actual turns used: 22.
