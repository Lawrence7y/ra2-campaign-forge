# R300J Audit - gate body and second allocator caller

You are a cross-family static audit agent on t628. Requested budget: 80 turns. Deliver as soon as a reproducible result exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Use bounded PE byte seeks and the decoded TSV only. Do not trust the executor summaries; recompute from the corpus.

Audit targets:
C1. TSV sha256 must be 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e and decoded rows 1392706. PE sha256 must be 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
C2. In one streaming TSV pass, exact token 0xb782c8 must have exactly four operand hits at 0x7d06ca, 0x7d06d2, 0x7d06e2 and 0x7d06e8, and fake tokens 0xb782c9 and 0xb782c7 must have zero. Classify each hit read or write from mnemonic and operand position.
C3. Bounded PE byte scan between 0x7d06c0 and 0x7d0703 must find c3 ret bytes at 0x7d06e1, 0x7d06e7, 0x7d06ff and 0x7d0702. The 0x7d06e8 gate body therefore ends at 0x7d06ff, and 0x7d06e2 is a separate one-instruction getter body.
C4. In the 0x7d06e8 gate body, the only indirect call is 0x7d06f5 ffd0 call eax, with eax defined at 0x7d06e8 from dword ptr [0xb782c8]. There are zero writes to 0xb782c8 inside that body and zero indirect jmps.
C5. Raw-rel32 E8 in-edges to 0x7c9442 must be exactly two, from 0x7c8e1d and 0x7c943a. Fake target 0x7c9443 must have zero. The 0x7c8e1d body must be 0x7c8e17..0x7c8e24 with push 1, push dword ptr [esp+8], call 0x7c9442, pop ecx, pop ecx, ret, and zero post-call uses of eax and zero scale-indexed stores.
C6. Both result.txt files and both summaries must be LF only, zero CR and zero backticks. Verify sha256 of _r300j/cardA/result.txt equals 8491a22920533d29bd8d7b02788d7dc2e8757727269f1e0e90f7ae0a064315b8 and _r300j/cardB/result.txt sha256 can be recomputed from disk; report it.

Write one script at /home/t628/projects/ra2-campaign-forge/_r300j/audit/audit_r300j.py that emits all six checks in one output file _r300j/audit/audit_out.txt. Mark each C1 through C6 PASS or FAIL with measured numbers. State an overall verdict. Do not edit any output of the executors. All files LF only, zero CR, zero backticks.
